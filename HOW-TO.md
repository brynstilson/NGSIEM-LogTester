# HOW-TO: Test a log with NG-SIEM Log Tester

This guide covers sending a test log through one of your Falcon NG-SIEM data connectors and checking which correlation rules it is likely to fire. Each step has a screenshot. The orange boxes and numbered badges in each screenshot mark the controls that step describes.

> **About the screenshots:** they were taken against the app's built-in mock Falcon API (`tests/mock_falcon.py`), so the connector names, rules and IDs are demo values. Your tenant shows its own connectors and rules in the same places.

## How it works

1. You choose an existing data connector.
2. The app clones that connector, sends your log to the clone, and then deletes the clone.
3. Your original connector is never changed.
4. Every submission is recorded in `logs/forensic.jsonl`.

## Before you start

**API client.** You need a Falcon API client with these scopes:

| Scope | Access | Used for |
|---|---|---|
| NGSIEM Data Connections | Read and Write | Listing connectors, cloning them, ingest tokens, deleting the clone |
| Correlation Rules | Read | The correlation rule check and rule-based samples (optional) |
| NGSIEM Parsers | Read | Simulating each connector's real parser for the rule check and samples (optional) |
| NGSIEM | Write | **Verify in NG-SIEM** after sending; it starts a search, which only reads data (optional) |

Without the Correlation Rules scope, the app still sends logs, but it can't check them against rules.

**Using the desktop app?** Run `NGSIEM-LogTester.exe` (or the macOS or Linux build). The window asks for your API client ID, secret and Falcon cloud the first time; skip to Step 1. **File > Change Falcon API credentials** and **File > Open data folder** are in its menu. See [Desktop app](README.md#desktop-app-portable-executable) in the README for where its data is kept.

**Running from source instead.** Setup only needs to be done once:

```bash
python -m venv .venv
```

```bash
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

```bash
copy .env.example .env
```

Edit `.env` and set `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET` and `FALCON_BASE_URL` for your cloud. Keep this file private, and never commit it.

**Start the app**, then open http://127.0.0.1:5000:

```bash
.venv\Scripts\python.exe app.py
```

The app has no login of its own and acts with the API client's rights, so by default it only listens on this computer (127.0.0.1).

**Running the app on a server and browsing from another machine:**
1. In the server's `.env`, set all four of these. The app refuses to start if any is missing:
   - `HOST=0.0.0.0`
   - `APP_ACCESS_PASSWORD`: the password operators sign in with
   - `APP_ADMIN_PASSWORD`: a different password, for the settings
   - `APP_ALLOWED_HOSTS`: the address you'll browse to, such as `10.0.0.5`
2. Allow the port through the server's firewall, for your workstation's IP address only. For example:
   `sudo ufw allow from <workstation-ip> to any port 5000 proto tcp`
3. Restart the app. It prints a warning that it is reachable from other machines; that's expected.
4. On the workstation, browse to `http://<server-address>:5000`. When the browser asks you to sign in,
   enter your name as the user name (it's recorded in the forensic log) and `APP_ACCESS_PASSWORD`.

The alternative is to leave `HOST` alone and use an SSH tunnel from the workstation:
`ssh -L 5000:127.0.0.1:5000 user@server`, then browse to http://127.0.0.1:5000.

For more detail, see [Running on a server](README.md#running-on-a-server-clientserver) in the README.

---

## Step 1: Get to know the main screen

![Main screen with the six controls numbered](docs/howto/01-overview.png)

| # | Control | What it does |
|---|---|---|
| 1 | **Data connector** | The connector whose parser will process your log |
| 2 | **Built-in sample event** | Fills in a ready-made vendor or rule sample, or leave it as **None** to paste your own log |
| 3 | **Raw log** | The log that will be sent. You can edit it freely |
| 4 | **Send as** | Chooses how the log is sent: wrapped as an HEC event, raw, or as XML |
| 5 | **Clone connector and send log** | Sends the log. This button stays disabled until a connector and a log are both set |
| 6 | **Settings** | Branding and contact details for this installation (Step 10) |

## Step 2: Choose a data connector

Click the **Data connector** box to open the list.

![Connector list with the PUSH and PULL groups and Okta prod highlighted](docs/howto/02-connector-picker.png)

- **A: PUSH connectors.** The log is sent through a clone of this connector.
- **B: PULL connectors.** These are handled differently; see Step 9.
- **Pick:** click the connector you want to test. This example uses **Okta prod**.

The list scrolls, and long names wrap so they stay readable. You can also use the arrow keys and Enter.

## Step 3: Confirm the connector details

![Connector details with the parser fields and the Refresh button highlighted](docs/howto/03-connector-details.png)

1. Check the **Parser** (here `okta-sso`), along with the type, status and vendor. The parser is what turns your log into NG-SIEM fields, so make sure it's the one you meant to test.
2. **Refresh** reloads the connector list, for example after a new connector is added in Falcon.

## Step 4: Choose a sample, or paste your own log

Click **Built-in sample event** to open the sample list.

![Sample list with the filter box and the Vendor sample logs group highlighted](docs/howto/04-sample-picker.png)

1. **Type to filter:** type any words from a name, in any order, such as `okta failed` or `aws console`. Case and punctuation are ignored.
2. **Vendor sample logs:** realistic logs in the format each vendor's NG-SIEM parser expects, such as Proofpoint TAP, Windows XML, Palo Alto CSV and Fortinet key=value.

Scroll further down to see the samples generated from correlation rules.

![Correlation rule samples with an Okta rule highlighted](docs/howto/04b-sample-rule-picker.png)

3. **Correlation rule groups:** samples built to match a correlation rule, grouped by vendor and product. Labels show whether a rule is configured in your tenant, and whether it is **not enabled**.
- **Pick:** this example uses **Okta - Repeated failed logins (configured)**.

To use your own log instead, leave the sample on **None: I'll paste my own log** and paste into **Raw log**. Paste one JSON object, or an array of objects to send several events. Plain text, such as a syslog line, needs **Raw** mode (Step 6).

### Save your own logs for later

![Saved custom log dropdown with the name box and the Save current log and Delete saved log buttons](docs/howto/04c-saved-custom-log.png)

The **Saved custom log** dropdown, under the built-in samples, holds logs saved by anyone using this app.

1. Put the log in **Raw log** and choose its **Send as** mode (Step 6).
2. Type a name in the box, such as `Windows failed logon`, and click **Save current log**. Using an existing name replaces that log after you confirm.
3. Later, choose it from **Saved custom log**. The log and its send mode are filled in.
4. To remove it, select it and click **Delete saved log**. If your installation has an administrator password, you'll be asked for it before the log is deleted.

To keep timestamps current, write `{{ISO_MS}}` (or `{{ISO}}`, `{{EPOCH}}`) where the time goes. It is replaced with the current time each time you load the log.

> All sample logs contain the marker `NGSIEM-LogTester-TEST`, which makes them easy to find in Advanced Event Search afterwards.

## Step 5: Review the correlation rule check

After a sample loads, or whenever you edit the log, the app estimates which rules the log is likely to fire.

![Sample loaded and the correlation rule check panel highlighted](docs/howto/05-sample-and-rule-check.png)

1. **Sample note:** says which rule the sample was built for and gives the app's own verdict, plus a link to the format reference for vendor samples.
2. **Raw log:** the sample is placed here and can be edited.
3. **Badge:** a summary, such as **Will probably trigger 1 rule**. **Reload rules** fetches rules again after you change them in Falcon.
4. **Rule list:** matching rules, grouped by vendor and product.

Click a rule to see why it matches:

![A rule expanded to show each condition and whether the log meets it](docs/howto/05b-rule-detail.png)

The table lists each condition the rule needs (**Rule wants**), the value the parser would produce (**Log has**), whether it is met, and how the value was worked out (**Based on**). When a rule *almost* matches, the app suggests what to change in the raw log, for example "The parser sets event.reason from the raw field "classification": give "classification" the value "phish"."

**Accepting suggestions:** next to each suggestion the app can carry out there's an **Apply** button, and **Apply all suggestions** when there are several. The app makes the change to the log for you: it finds the raw field the parser reads, for example `classification` for `event.reason`. It then re-checks and says whether the rule now matches. Click **Undo** to put the log back. Nothing is sent until you click **Clone connector and send log**. Suggestions that depend on the connector rather than the log, such as a different `#Vendor`, have no button.

**Missing data:** if the rule sample can't fire from one log on its own, a **Missing data for this rule** panel appears. This happens, for example, when the rule joins events from another source, checks live threat intelligence, or counts several events. For each item, pick one of the example values or choose **Enter my own value...**, then click **Apply values**. For rules that join several sources, the panel also builds the other source's event with the same shared value. Send it through a connector with the parser it names, using **Load into the log window**, in the order and within the time the panel gives.

**Information icons:**
- **(i) next to the badge, simulated parsed event:** hover over it to see the event the connector's parser would produce from your log: tags, ECS fields and `Vendor.` fields. The app runs the parser's own logic from your tenant to work this out. Fields it can't predict, such as values from lookup files, are marked unknown.
- **(i) next to "Can't fully check":** hover over it to see why, for example a query that correlates several events, or a field set from a lookup file.
- **(i) next to a rule's verdict:** the same reasons, for that rule alone.

> **This is a prediction.** NG-SIEM's own evaluation is the final answer. After sending, use **Verify in NG-SIEM** (Step 8) to check against it.

### Optional: include CrowdStrike's rule templates

By default, only rules configured in your tenant are checked, which takes a single API call. To also get samples and checks for CrowdStrike's published rule templates:

![Template button and its status message highlighted](docs/howto/06-load-templates.png)

1. Click **Load samples for CrowdStrike rule templates**. Loading can take 15 seconds or more, because there are over 1,600 templates. Click the button again to hide them.
2. The status line shows how many configured-rule and template samples are listed.

Samples are built against your tenant's real parsers and checked by simulating them. A sample the check doesn't expect to fire its rule is labelled **incomplete** in the list, and the note under the list says why.

**New rules appear automatically:** the app re-reads your configured rules every `RULE_REFRESH_MINUTES` (15 by default, set in `.env`), and the list updates within about a minute, keeping your selection. **Reload rules** re-reads them immediately.

## Step 6: Choose how to send the log

![Send as list with HEC event and Raw highlighted, plus the Format JSON button](docs/howto/07-send-mode.png)

- **A: HEC event** wraps each JSON object as `{"event": ...}`. Use this for JSON logs, which covers most vendor samples.
- **B: Raw** sends the text as-is to the `/raw` endpoint. Use it for plain-text logs such as syslog, CSV or key=value, or when the parser expects the exact original bytes.
- **XML** sends XML to the `/raw` endpoint. JSON objects are converted to XML first, one `<event>...</event>` document per object. A log that is already well-formed XML is sent exactly as written. Use it when the parser expects XML.
- **Send Windows event XML as the Falcon LogScale Collector would** (on by default): Windows event XML is sent the way a host running the Falcon LogScale Collector ships it, with its `@collect.*` fields and, for the render formats, `windows.*` fields, to the HEC event endpoint whatever **Send as** says. Pick the collector's `format` to match your collector configuration (`renderFieldsWithXML` is its default) and, if you like, its source name. Untick it to send the bare XML.
- **C: Format JSON** pretty-prints the log and flags invalid JSON before you send it.

## Step 7: Send the log and acknowledge any rules that will fire

Click **Clone connector and send log**.

If the log is likely to fire an **enabled** rule in your tenant, a warning appears first. **Nothing is sent until you confirm.**

![Acknowledgement dialog listing the rule and the unchecked checkbox](docs/howto/08-acknowledge.png)

1. Review the rules that will probably fire. Firing them may raise detections, open cases or send notifications to your SOC.
2. Tick **I acknowledge that these correlation rules will probably fire.**

![Checkbox ticked and the Proceed button highlighted](docs/howto/09-acknowledge-proceed.png)

3. Click **Proceed** to send the log, or **Cancel** to go back and edit it.

Each acknowledgement is recorded in the forensic log. The server checks it again, so a submission without one is refused.

> Tip: before sending a log that will fire a rule, tell your SOC, or search afterwards for detections that mention `NGSIEM-LogTester-TEST`.

## Step 8: Read the result

![Result banner and the collapsed verbose log highlighted](docs/howto/10-result.png)

1. **Result banner:** green means the cloned connector accepted the log and the clone was deleted. Red explains what failed, for example a rejected log, a missing scope, or a clone that couldn't be deleted (the banner then names the clone so you can remove it in Falcon).
2. **Verbose log:** click it to see every step and API call, with tokens redacted.

![Verbose log expanded showing timestamped steps and API calls](docs/howto/10b-verbose-log.png)

The verbose log shows, in order:
- the forensic record ID;
- your acknowledgement;
- validation;
- the source connector;
- each API call (clone, token, ingest, delete) with its HTTP status.

Use it when troubleshooting, or attach it to a ticket.

**To confirm the parser worked,** click **Verify in NG-SIEM** under the result banner, a minute or two after sending. It finds your events in NG-SIEM, shows NG-SIEM's parsed event, compares it with the app's simulation, and re-checks the rules against what NG-SIEM actually produced. If nothing is found yet, wait a minute and click again. It needs the **NGSIEM: Write** scope; without it, the app says so. You can also search Falcon **Advanced Event Search** for `NGSIEM-LogTester-TEST`.

## Step 9: Testing a PULL connector

![S3 pull connector selected with the pull note and type highlighted](docs/howto/11-pull-connector.png)

1. A PULL connector, such as an S3 or API poller, has no endpoint to push to. So the app sends your log through a **temporary HEC connector that uses the same parser**.
2. **Type: Pull** confirms that this connector type is selected.

This tests the **parser**, not the vendor's pull integration itself.

## Step 10: Brand the app and add contact details (administrators)

Click **Settings** in the top-right corner.

![Application settings dialog with the title, logo, contact name and Save highlighted](docs/howto/12-settings.png)

1. **Header title:** replaces "NG-SIEM Log Tester" at the top of the page.
2. **Company logo:** PNG, JPEG, GIF or WebP, up to 1 MB. Once a logo is set, a **Remove the current logo** option appears.
3. **Contact details:** name, email, phone and a short note, for example who to ask for help or a ticket queue.
4. **Save** applies the changes for everyone who uses this installation.

If `APP_ADMIN_PASSWORD` is set in `.env`, the dialog also asks for that password before saving. Every change is recorded in the forensic log as `settings_changed`.

The result:

![Header with the new logo and title](docs/howto/13-branding-header.png)

1. The logo and 2. the title appear in the header.

![Contact footer at the bottom of the page](docs/howto/14-contact-footer.png)

3. The contact details appear at the bottom of the page.

Settings are stored locally in `app_settings.json` and `branding/`. Git ignores both.

---

## Quick reference

| I want to... | Do this |
|---|---|
| Test a vendor parser | Pick the connector, choose a **Vendor sample log** (or paste your own), and send |
| Check that a rule fires | Pick the rule's sample, review the rule check (Step 5), send, and acknowledge |
| Avoid firing rules | Edit the log until the badge shows no rules, or use a connector whose rules are disabled |
| Send syslog, CSV or key=value text | Set **Send as** to **Raw** |
| Send a JSON log as XML, or send XML | Set **Send as** to **XML** |
| Test Windows events as a Falcon LogScale Collector sends them | Leave **Send Windows event XML as the Falcon LogScale Collector would** ticked, and match its format to your collector |
| Reuse a log of my own | Save it under **Saved custom log**, then pick it from that list next time |
| See what happened | Open **Verbose log**, or read `logs/forensic.jsonl` |
| Find the test events | Search Advanced Event Search for `NGSIEM-LogTester-TEST` |

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| The connector list is empty, or there's an authorization error | Check `.env` credentials, `FALCON_BASE_URL` for your cloud, and the **NGSIEM Data Connections** scope |
| The rule check says rules couldn't be loaded | Add the **Correlation Rules: Read** scope, then click **Reload rules** |
| **Clone connector and send log** is greyed out | Choose a connector and enter a log first |
| A "log rejected" error for plain text | Switch **Send as** to **Raw** |
| A warning that the clone wasn't deleted | Delete the named clone in Falcon under Data connectors |
| A settings save is refused | Enter the `APP_ADMIN_PASSWORD` from `.env` |
| Port 5000 is already in use | Set `PORT=5050` (or another free port) in `.env` and restart |
| Can't connect from another machine | Set `HOST=0.0.0.0` and the other three settings in `.env`, open the port in the server's firewall, and restart (see "Before you start") |
| The app exits at startup with `ERROR: ... must be set` | `HOST` allows other machines, so set the setting it names in `.env` |
| "Unknown host name" (HTTP 421) | Add the address you typed in the browser to `APP_ALLOWED_HOSTS` and restart |
| "Too many wrong passwords" (HTTP 429) | Wait 5 minutes, or restart the app to clear the lockout |
| "Too many requests that call the Falcon API" (HTTP 429) | Wait the number of seconds shown; the limit is 30 a minute per address |
| "Unknown data connector" | The connector was added or removed in Falcon since the list loaded. Click **Refresh** and choose it again |
| Still can't connect after setting `HOST` | Check that the startup output says `Running on all addresses`, test with `curl http://127.0.0.1:5000` on the server, then check the firewall, including any cloud security group |
