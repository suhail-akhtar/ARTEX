// An approval.created live notice is emitted when the request row is inserted,
// before the request is settled. Turbo mode, a block rule and the target gate
// settle their requests within milliseconds of that insert, so announcing
// every notice would interrupt the operator over approvals nobody has to
// decide. Wait briefly and check the row before raising the notice.
// Author: Suhail Akhtar — Bug fix: stop repeated "Approval needed" toasts for
// approvals that were already auto-decided.

export const APPROVAL_NOTICE_SETTLE_MS = 600;

type ApprovalStatus = { status?: string } | null | undefined;

export async function approvalStillPending(
  id: number,
  lookup: (id: number) => Promise<ApprovalStatus>,
  wait: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
): Promise<boolean> {
  // A notice without an id cannot be verified; keep the old behaviour (announce).
  if (!Number.isFinite(id) || id <= 0) return true;
  await wait(APPROVAL_NOTICE_SETTLE_MS);
  try {
    return (await lookup(id))?.status === "pending";
  } catch (error) {
    // A deleted row (404) is no longer an open request. Any other failure is a
    // transient lookup error, so keep the old behaviour: announce rather than
    // silently drop an approval the operator may still have to decide.
    const status = (error as { status?: number } | null)?.status;
    return status !== 404;
  }
}
