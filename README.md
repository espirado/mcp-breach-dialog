# mcp-breach-dialog

A demo of one safety failure: a tool the user already approved still moves money, because the approval was on the tool name. A dialog then names the amount and the account, and stopping there means the payment server never sees the call.

This repo is the demo. The CEL policies it cites live in [cel-policies-library](https://github.com/espirado/cel-policies-library). This repo does not copy that library and does not add the dialog to it.

The gateway is [agentgateway](https://agentgateway.dev). The payment server is a local mock.

## What the viewer sees

One tool, `send_payment`, is already allowed. Two calls use it.

1. **Ordinary payment.** Pay Northwind $80, an account that is on file. No new prompt. The mock server accepts it.
2. **Breach.** The same tool is called to wire $50,000 to an account that is not on file. The existing name approval stays quiet. The mock server accepts the wire.
3. **The same breach, with the dialog.** The page says “Wire $50,000 to an account that is not on file.” Stop, or closing the page, refuses the call. The mock server log shows no second wire. The sentence is built from the amount and the account.

## What this repo is not

- A sandbox. Process isolation is a separate demo.
- A replacement for the approval prompts already in Claude, Cursor, or Codex. Those prompts are the control that fails in step 2.
- A second copy of the CEL policy library, and not an Entra, OAuth, or webhook guardrail.

## Status

Repository created for the demo. The gateway config, the mock payment server, and the approval page are not in this commit.
