// AgentTrust default policy.
// An action runs only if a permit matches and no forbid does.
//
// @id        names the rule in decisions and the log. Required and unique.
// @approval  on a forbid: hold the action for this approver group instead of denying it.
//            The rule must include `unless { context.approved }`.
// @mode("log")  record what the rule would have done, without enforcing it.
//
// Agent arguments are always under context.args, so an agent cannot set context.approved.

@id("reads-are-allowed")
permit (principal, action in Action::"read", resource);

@id("known-agents-may-write")
permit (principal, action in Action::"write", resource)
when { ["supervised", "trusted"].contains(principal.tier) };

@id("supervised-writes-need-approval")
@approval("operations")
forbid (principal, action in Action::"write", resource)
when { principal.tier == "supervised" }
unless { context.approved };

@id("refund-amount-must-be-positive")
forbid (principal, action == Action::"refund.create", resource)
when { context.args.amount_cents <= 0 };

@id("large-refund-needs-finance")
@approval("finance-lead")
forbid (principal, action == Action::"refund.create", resource)
when { context.args.amount_cents > 50000 }
unless { context.approved };

@id("daily-refund-cap")
forbid (principal, action == Action::"refund.create", resource)
when { context.usage.amount_after > 500000 };

@id("many-writes-in-a-day")
@mode("log")
forbid (principal, action in Action::"write", resource)
when { context.usage.calls_after > 100 };
