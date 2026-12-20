package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
)

// A chat-bridge chat can talk to the assistant: /ask <text> always does, and a
// message without a slash does when the chat has no task selected (with a task
// selected it still goes to that task's main agent). Each chat has its own
// assistant conversation, visible in the console under Chat; proposals the
// assistant makes there are confirmed in the console.

// bridgeAssistantConvKey is the settings key of a chat's assistant conversation.
func bridgeAssistantConvKey(kind, chatID string) string {
	return "chatbridge_assistant_conv:" + kind + ":" + chatID
}

func (s *Server) bridgeAssistantConversation(req chatbridge.Request) (*db.Conversation, error) {
	pg := s.m.PG()
	key := bridgeAssistantConvKey(req.Kind, req.ChatID)
	if raw, ok, err := pg.GetSetting(key); err == nil && ok {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil {
			if c, err := pg.GetConversation(id); err == nil && c != nil {
				return c, nil
			}
		}
	}
	title := fmt.Sprintf("%s chat with the assistant", chatBridgeKindLabel(req.Kind))
	c, err := pg.CreateConversationWithOptions(assistantAgentKey, title, nil, true, false)
	if err != nil {
		return nil, err
	}
	if err := pg.SetSetting(key, strconv.FormatInt(c.ID, 10)); err != nil {
		return nil, err
	}
	return c, nil
}

func chatBridgeKindLabel(kind string) string {
	if kind == "" {
		return "Bot"
	}
	return strings.ToUpper(kind[:1]) + kind[1:]
}

func (s *Server) bridgeAsk(ctx context.Context, req chatbridge.Request) string {
	text := strings.TrimSpace(req.Args)
	if text == "" {
		return "Ask the assistant anything about ARTEX, for example: /ask what needs me right now?"
	}
	return s.bridgeAssistant(ctx, req, text)
}

// bridgeAssistant starts an assistant turn and relays its answer when it ends.
func (s *Server) bridgeAssistant(_ context.Context, req chatbridge.Request, text string) string {
	if strings.TrimSpace(text) == "" {
		return bridgeNoTaskReply
	}
	c, err := s.bridgeAssistantConversation(req)
	if err != nil {
		log.Printf("%s assistant conversation of chat %s: %v", chatBridgeLogTag(req.Kind), req.ChatID, err)
		return "Could not reach the assistant. Try again."
	}
	if s.resolveChatAgent(c) == nil {
		return "The assistant is not available: " + s.chatUnavailableReason() + "."
	}
	agentMessage, err := composeChatMentionMessage(s.m.pg, text)
	if err != nil {
		return "Could not send the message: " + err.Error()
	}
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	if s.chatBusy[busyKey] {
		s.chatMu.Unlock()
		return "The assistant is still answering your previous message. Send this one again when that answer arrives."
	}
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()

	ua := userActivityWithAttachments(c.AgentKey, text, nil)
	ua.Summary, ua.Detail = firstLine(text, 200), text
	userSeq, err := s.m.pg.AppendConvActivity(c.ID, ua)
	if err != nil {
		log.Printf("[conv %d] append user msg failed: %v", c.ID, err)
	}
	_ = s.m.pg.TouchConversation(c.ID)
	log.Printf("%s user %s in chat %s sent a message to the assistant (conversation %d)", chatBridgeLogTag(req.Kind), req.UserID, req.ChatID, c.ID)
	started := time.Now()
	go func() {
		s.runConversationSync(c, agentMessage, busyKey, nil)
		s.bridgeRelayAssistant(req, c.ID, userSeq, started)
	}()
	return "Asking the assistant. Its answer will follow here."
}

// bridgeRelayAssistant sends the assistant's last answer of the turn, and any
// proposal it left waiting, back to the chat.
func (s *Server) bridgeRelayAssistant(req chatbridge.Request, convID, afterSeq int64, started time.Time) {
	answer, _ := s.m.pg.LastConversationAnswer(convID, assistantAgentKey, afterSeq)
	var b strings.Builder
	switch {
	case strings.TrimSpace(answer) == "":
		b.WriteString("The assistant finished without a text answer.")
	case !s.bridgeShareText(s.ctx, req.Kind):
		b.WriteString("The assistant answered. Read it in ARTEX.")
	default:
		b.WriteString("Assistant:\n\n" + chatbridge.SafeText(answer, nil, chatBridgeAnswerRunes))
	}
	if props, err := s.m.pg.ListProposals("open", convID, 10); err == nil {
		fresh := 0
		for _, p := range props {
			if p.CreatedAt.After(started) {
				fresh++
			}
		}
		if fresh > 0 {
			fmt.Fprintf(&b, "\n\n%d proposal(s) wait for your confirmation in ARTEX.", fresh)
			if base := trimTrailingSlash(notifyPublicBaseURL(s.m.PG())); base != "" {
				b.WriteString("\n" + base + "/inbox")
			}
		}
	}
	if base := trimTrailingSlash(notifyPublicBaseURL(s.m.PG())); base != "" {
		fmt.Fprintf(&b, "\n\nFull conversation: %s/chat?c=%d", base, convID)
	}
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	if err := s.chatBridges.Deliver(ctx, req, b.String()); err != nil && s.ctx.Err() == nil {
		log.Printf("%s assistant answer to chat %s not delivered: %v", chatBridgeLogTag(req.Kind), req.ChatID, err)
	}
}
