-- New conversations start with Turbo off. Turbo accepts the approval requests an
-- assistant raises, so it has to be the operator's choice, never a default the
-- client forgot to send. Existing conversations keep their value: the chat
-- header shows it and turns it off.
ALTER TABLE conversations ALTER COLUMN turbo SET DEFAULT false;
