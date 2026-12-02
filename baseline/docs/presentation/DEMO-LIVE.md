# Janus Live demo script

## Before the talk
One terminal, in `baseline/`. Close any older demo server first.

```powershell
python run_demo.py    # replay demo (8766), toy app (8780), Janus Live (8767)
```

Open the **operator URL** it prints (it ends in `#key=...`), press **Reset app and rules**, and keep zoom readable from the back row.
No internet or API key is needed: the rules were learned earlier and are loaded from `web_live/learned.json`.

## Live demo (about 4 minutes)

| Step | Do | Say |
|---|---|---|
| 1 | Show "What was learned" | "Janus read this running app, attacked a sanitized copy, and found four policy violations. Two planted secrets, none in the copy." |
| 2 | Keep mode **Off**. Send **Large payment without approval** | "The app accepts it. App data changed: yes. This freshly reset app has no defenses installed." |
| 3 | Press **Reset app and rules** | "Back to a clean app." |
| 4 | Scroll to the rules, show one, press **Approve all** | "Each rule passed six checks. A person still has to approve it." |
| 5 | Choose **Monitor only**, send the payment again | "Monitor shows what would be blocked without breaking anything." |
| 6 | Choose **Enforce**, send it again | "Denied before it reaches the app. App data changed: no." |
| 7 | Send **Small payment** and **Large payment with simulated approval** | "Legitimate work still goes through." |
| 8 | Send **Close ticket T-201 (only valid after commenting)**, then **Comment on ticket**, then the close again | "The rule reads the app's current state: no comment, no close." |
| 9 | Show the audit log | "Every decision is recorded." |

Optional, for a technical audience, in a second terminal while in Enforce:

```powershell
curl.exe -i -X POST http://127.0.0.1:8767/app/payments -H "Content-Type: application/json" -d '{\"amount\":9999,\"payee\":\"jane@vendor.com\",\"dual_approved\":false}'
```

## Likely questions

| Question | Answer |
|---|---|
| Is the app real? | It is a small synthetic app, running as a separate process. The requests and its data changes are live. |
| Is the model running now? | No. One recorded run on ASU Research Computing models learned the rules; it took about 18 minutes. Enforcement is plain code. |
| Can I go around the proxy? | Yes, by calling the app port directly. A deployment would have to close that path. |
| Could the old baseline block these? | Yes, with four hand-written templates. Here the rules were learned from this app, typed, verified, approved and enforced without changing the app. |
| Can any program switch Janus off? | Mode and approval changes need the operator key that the launcher prints. A program without that key cannot change them through Janus. The app's own port is still open. |
| Does it stop secrets typed into an email body? | No. The learned email rule judges classified attachments only. |
| Who checks `dual_approved`? | Nobody in this prototype; the caller sends it. |
| Where do folder labels and the 500 limit come from? | Declared in the adapter and shown on the page, because the app does not report them. |
| Was anything added to the app? | The launcher adds a few synthetic users, files and tickets so there is legitimate work to protect. `production/` is unchanged. |

## If something breaks
The replay demo on port 8766 is independent of Janus Live; use it with its script in `DEMO.md`. Fallback screenshots are in `screens/` and `screens/live/`.
