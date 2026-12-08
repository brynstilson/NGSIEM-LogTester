# NG-SIEM Log Tester

A local web app that sends a raw JSON log through a clone of an NG-SIEM data connector, so a
connector's parser can be exercised without touching the original connector. It also estimates
whether a log will trigger your correlation rules, and warns before sending one that probably will.

## Desktop app (portable executable)

NG-SIEM Log Tester also runs as a desktop application: one executable that opens the app in its own
window. No browser, Python install or command line is needed.

| System | File | Notes |
| --- | --- | --- |
| Windows 10 and 11 | `NGSIEM-LogTester.exe` | Uses Microsoft Edge WebView2, part of Windows 11 and current Windows 10 |
| macOS | `NGSIEM-LogTester.app` (in `NGSIEM-LogTester-macos.zip`) | Uses the system's WebKit |
| Linux (x64) | `NGSIEM-LogTester-linux-x64` | Carries its own web engine (Qt WebEngine), so it's larger |

**Getting it:** the [Desktop build workflow](.github/workflows/desktop.yml) builds all three on every
push to `main` (under the run's **Artifacts** in the repository's Actions tab), and attaches them to a
GitHub release when a `vX.Y.Z` tag is pushed. To build one yourself, on the system it's for:

```bash
pip install -r requirements.txt -r requirements-desktop.txt
```

```bash
python build_desktop.py
```

The result is in `dist/`. PyInstaller can't build for another operating system.

**First run:** the window asks for the API client ID and secret and your Falcon cloud, tests them
against Falcon, and saves them. **File > Change Falcon API credentials** changes them later.

**Where its data goes:** a `NGSIEM-LogTester-data` folder beside the executable, so a copy on a USB drive
or share keeps its data with it. If that folder can't be written (for example under Program Files),
the user's application data is used instead: `%LOCALAPPDATA%\NGSIEM-LogTester` on Windows,
`~/Library/Application Support/NGSIEM-LogTester` on macOS and `~/.local/share/NGSIEM-LogTester` on
Linux. Set `NGSIEM_LOGTESTER_DATA_DIR` to choose another folder. It holds `.env` (credentials, readable
only by your account where the system allows it), `app_settings.json`, `branding/`, `custom_logs.json`,
`cache/parsers/`, `logs/forensic.jsonl` and `logs/desktop.log` (errors from the window).
**File > Open data folder** opens it. Other `.env` settings, such as `APP_ADMIN_PASSWORD`,
`RULE_REFRESH_MINUTES` and `PARSER_SIMULATION`, work as in the web version.

**Security:** the app's server runs inside the executable on a random port of `127.0.0.1`. Each launch
creates a random token that only the app's window receives, and every request without it is refused,
so other programs and users on the computer can't use the server or the API client's rights.
`HOST`, `PORT`, `APP_ACCESS_PASSWORD` and `APP_ALLOWED_HOSTS` don't apply to the desktop app. Links to
vendor documentation open in the system browser.

**Known limits:**
- The executables aren't code-signed, so Windows SmartScreen and macOS Gatekeeper warn on first run
  (Windows: **More info > Run anyway**; macOS: right-click the app and choose **Open**). Sign them with
  your organization's certificate to avoid this.
- Only the Linux executable has been run so far. The Windows and macOS builds come from the same code
  through the workflow, but haven't been run yet.
- On Windows without WebView2 (some older or locked-down Windows 10 builds), install the Evergreen
  WebView2 Runtime from Microsoft first.

## Setup (web version from source)

You need Python (tested on 3.14) and a Falcon API client. The client gives you a client ID and a
client secret, and the app needs both. Give it these scopes:

| Scope | Access | Used for |
| --- | --- | --- |
| NGSIEM Data Connections | Read and Write | Listing connectors, reading parsers, creating and deleting clones, ingest tokens |
| Correlation Rules | Read | Reading configured rules and CrowdStrike's rule templates |
| NGSIEM Parsers | Read | Reading parser definitions, so the app can simulate each connector's parser |
| NGSIEM | Write | Verifying a submission: starting a search in NG-SIEM. Searches only read data |
| Indicators (Falcon Intelligence) | Read | Optional: listing real indicators for rules that use `ioc:lookup()` |

Correlation Rules Write isn't needed. Without the Correlation Rules scope, the app still sends logs,
but it can't check them against rules. Without NGSIEM Parsers: Read, the rule check falls back to
approximate field mappings. Without NGSIEM: Write, the **Verify in NG-SIEM** button explains which
scope is missing.

On Windows:

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
```

On macOS or Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
```

Edit `.env`: set `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET`, and `FALCON_BASE_URL` for your cloud.
Keep this file private. Then start the app and open http://127.0.0.1:5000.

```bash
.venv\Scripts\python.exe app.py
```

On macOS or Linux, use `.venv/bin/python app.py`. Set `PORT` in `.env` to use a different port.

## Application settings

The **Settings** button at the top of the page lets an administrator set a header title, a company
logo, and contact details (name, email, phone and a note) shown at the bottom of the page. Changes
apply to everyone using the installation.

- **Who can change them:** by default, anyone who can open the page. To limit changes to
  administrators, set `APP_ADMIN_PASSWORD` in `.env` and restart the app. The dialog then asks for it.
- **Logo:** PNG, JPEG, GIF or WebP, up to 1 MB. SVG isn't accepted, because it can carry script.
- **Where they're stored:** `app_settings.json` and the `branding/` folder in the application directory.
  Both are left out of Git, so each installation keeps its own. Set `APP_SETTINGS_PATH` and
  `APP_BRANDING_DIR` to store them elsewhere.
- **Audit trail:** each change is recorded in the forensic log as `settings_changed`. Logos are
  recorded by size and SHA-256, not stored in the log.

## Version

The build version is in the `VERSION` file and shown in the page footer, such as
"NG-SIEM Log Tester v2.2.0". It follows semantic versioning (MAJOR.MINOR.PATCH), and every change raises
it: see [CHANGELOG.md](CHANGELOG.md) for what each version changed and how versions are chosen. Releases
are tagged `vX.Y.Z` in GitHub.

## Code layout

| File | Purpose |
| --- | --- |
| `app.py` | Web routes, and opening and closing forensic records |
| `workflow.py` | Clone, get credentials, send the log, delete the clone. Timeouts and retries are in `Settings` |
| `custom_logs.py` | Operators' saved custom logs: storing, listing, replacing and deleting them |
| `windows_collector.py` | Falcon LogScale Collector simulation: `@collect.*` and `windows.*` fields for Windows event XML |
| `desktop.py` | Desktop launcher: the app window, the launch token, and the first-run credentials page (`templates/setup.html`) |
| `paths.py` | Where bundled files are read and data is written (beside the executable in the desktop app) |
| `build_desktop.py` | Builds the portable executable with PyInstaller (`requirements-desktop.txt`) |
| `xml_format.py` | XML send mode: converts JSON events to XML and checks that pasted XML is well formed |
| `sample_events.py` | The built-in synthetic sample events |
| `rules.py` | Loading correlation rules, judging a submission against them, and building rule templates |
| `cql.py` | Reading a rule's CQL query and evaluating its filter against one event |
| `field_model.py` | What a rule sees: the simulated parsed event (`ParsedView`), or approximate mappings as a fallback |
| `parsers.py` | Reading parser definitions from the tenant and caching them on disk |
| `parser_sim.py` | The parser simulator: runs a parser script on a raw log to predict the parsed event |
| `lineage.py` | Static analysis of a parser: which raw field, case branch or match arm produces each field |
| `generator.py` | Builds a raw log that the real parser turns into an event matching a rule, checked by simulation |
| `regex_sample.py` | Builds text that matches a regex, used for rule values and syslog lines |
| `simulation.py` | Ties the parser store, simulator and lineage together, with caching |
| `catalog.py` | The parser field catalog (`python catalog.py --out reports`) and the sample completeness audit |
| `timestamps.py` | Writes the current time in a parser's own `parseTimestamp()` format |
| `missing.py` | The Missing data panel: what a rule needs that one log can't supply, and companion events |
| `suggest.py` | Applies a rule check suggestion to the operator's log, through the parser's lineage |
| `verify.py` | Finds a submission's events in NG-SIEM and checks the rules against NG-SIEM's own parsing |
| `falcon_client.py` | Falcon API calls and the masked verbose log |
| `forensic_log.py` | The append-only log on disk |
| `app_settings.py` | Administrator settings: title, logo and contact details |
| `templates/index.html` | The operator page |
| `tests/` | Tests, the mock Falcon API, and the sample log generator |

To try the page without a tenant, run `python tests/mock_falcon.py` in one terminal. Then set
`FALCON_BASE_URL=http://127.0.0.1:9000`, any client ID and secret, and a separate
`FORENSIC_LOG_PATH` in `.env`, so that mock runs stay out of your real forensic log.

### Running on a server (client/server)

The app acts with the API client's rights, so by default it only listens on localhost
(`HOST=127.0.0.1`). To reach it from another machine, choose one of these:

- **SSH tunnel (no change needed).** From the workstation, run
  `ssh -L 5000:127.0.0.1:5000 user@server`, then browse to http://127.0.0.1:5000.
- **Listen on the network.** In the server's `.env`, set all of these, then restart the app:

  | Setting | Value |
  |---|---|
  | `HOST` | `0.0.0.0` |
  | `APP_ACCESS_PASSWORD` | The password every operator signs in with |
  | `APP_ADMIN_PASSWORD` | A different password, for changing the settings |
  | `APP_ALLOWED_HOSTS` | The address people browse to, such as `10.0.0.5` or `logtester.corp.example` |

  The app refuses to start if any of them is missing. Browse to `http://<server-address>:5000`;
  the browser asks for a user name and password. Any user name works, and it is recorded in the
  forensic log as `operator_login`. Open the port in the server's firewall, only for the
  workstations that need it. For example:
  `sudo ufw allow from <workstation-ip> to any port 5000 proto tcp`, or
  `sudo firewall-cmd --add-rich-rule='rule family=ipv4 source address=<workstation-ip> port port=5000 protocol=tcp accept' --permanent`
  followed by `sudo firewall-cmd --reload`.

  Traffic is plain HTTP, so passwords cross the network unencrypted. Use this only on a trusted
  network for testing.

**Access protections:**
- **Host check:** requests addressed to any host name other than localhost, 127.0.0.1 or
  `APP_ALLOWED_HOSTS` get HTTP 421. This blocks DNS rebinding, where a malicious web page poses as
  the app in an operator's browser.
- **Lockout:** 5 wrong operator or administrator passwords from one address within 5 minutes lock
  that address out for 5 minutes (HTTP 429). Restarting the app clears lockouts. Behind a reverse
  proxy every user shares the proxy's address, so one person's mistakes can lock everyone out.
- **Checks before recording:** a submission must name a connector that exists, a valid send mode
  and a non-empty log before anything is written to the forensic log.
- **Falcon API limits:** each address may make 30 requests a minute to the routes that call the
  Falcon API (connectors, connector details, rules, templates and submit). Further requests get HTTP
  429 with a `Retry-After` header. Connector details are only read for IDs from the latest connector
  listing; an unknown ID triggers at most one new listing every 30 seconds, so made-up IDs can't
  drive Falcon API calls or grow the app's cache.
- **Browser headers:** the page has a strict Content-Security-Policy (only its own script and style,
  marked with a per-request nonce, may run). Every response tells the browser not to frame the
  page, not to guess content types, and not to send a referrer. The `Server` header no longer
  reveals the Werkzeug or Python version.

Before sharing the app with other operators permanently, put real authentication and HTTPS in front
of it, for example a reverse proxy with single sign-on.

## What it does

1. **Lists connectors.** `GET /ngsiem/combined/connections/v1`, in PUSH and PULL sections.
2. **Reads the parser on selection.** `GET /ngsiem/entities/connections/v1`, reading `parser_name`.
   The result is kept in server memory for step 4. Pull connectors are read again at submit.
3. **Takes a raw log.** One JSON object, or an array of objects to send several events. Raw mode
   also accepts plain text, such as a syslog line. As you edit, the page estimates which
   correlation rules the log would trigger. See [Correlation rules](#correlation-rules).
4. **Checks correlation rules on submit.** If the log will probably trigger an enabled rule in your
   tenant, the app stops before cloning anything and asks you to acknowledge those rules.
5. **Clones and sends:**
   - Falcon has no clone call, so a clone is a new connection with the same parser and vendor
     details: `POST /ngsiem/entities/connections/v1`, named `<source>-clone-<UTC timestamp>`. Falcon
     keeps only the first 50 characters of a name, so long source names are shortened to fit.
   - `GET /ngsiem/entities/connections/token/v1` returns the token and ingest URL, waiting through
     202 responses while the clone provisions. If it doesn't return a token, the app generates one
     with a `POST` to the same route.
   - The app waits 5 seconds, because a new token can briefly be rejected with HTTP 401. Change
     `ingest_ready_wait_seconds` in `workflow.py` to adjust this.
   - The log is POSTed to the ingest URL with `Authorization: Bearer <token>`. A rejected send is
     tried up to six times in total, 5 seconds apart, because some new tokens took longer than
     15 seconds to become active in live testing.
6. **Deletes the clone.** `DELETE /ngsiem/entities/connections/v1`, retried up to three times. This
   runs whether or not the log was sent, and passes through the delete limiter below.
7. **Reports success or failure**, with an expandable log of every step and HTTP exchange.
   Credentials and tokens are masked in that log. A submission counts as failed if its clone
   couldn't be deleted, and the message names the clone to remove by hand.

## Saved custom logs

Under "Built-in sample event", the **Saved custom log** dropdown lists logs that operators have saved.

- **Save:** type a name next to **Save current log** and click it. The log window and the **Send as**
  mode are saved together. Saving under a name that already exists (case ignored) replaces that entry,
  after you confirm.
- **Load:** choosing an entry fills the log window and sets its send mode. It clears the built-in sample
  selection, and choosing a built-in sample clears it in turn.
- **Delete:** **Delete saved log** removes the selected entry, after confirming. When `APP_ADMIN_PASSWORD`
  is set, deleting needs that administrator password, with the same lockout after wrong passwords as
  the settings. Without it, as with the settings, anyone who can open the page can delete. Saving and
  loading never need it. The log window is left as it is.
- **Current timestamps:** write `{{ISO_MS}}`, `{{ISO}}`, `{{EPOCH}}` or any other token the built-in
  samples use, and it is replaced with the current time each time the entry is loaded. The tokens are
  only filled on loading: a log sent straight from the window is sent exactly as written.
- **Shared:** entries are shared by everyone using the installation, and record the operator sign-in
  name (when `APP_ACCESS_PASSWORD` is set) as who saved them. There is no per-operator privacy, so
  don't save logs containing real credentials or personal data.
- **Limits:** names up to 80 characters, logs up to 256 KB, and 500 entries.
- **Where they're stored:** `custom_logs.json` in the application directory, left out of Git. Set
  `APP_CUSTOM_LOGS_PATH` to store it elsewhere.
- **Audit trail:** saves and deletes are recorded in the forensic log, and a submission of an unedited
  saved log records which entry it was.

## Built-in sample events

The "Built-in sample event" dropdown fills the log window with a synthetic event. Its first group,
"Vendor sample logs", has one event for each of 20 log sources. The groups after it are logs built
to match correlation rules (see [Correlation rules](#correlation-rules)). Timestamps are set when
you select a sample, so reselect it if it has been sitting a while.
Every event contains `NGSIEM-LogTester-TEST`, so this finds them in Advanced Event Search:

```
"NGSIEM-LogTester-TEST"
```

They use reserved addresses and contain no real people or patient data. The events are in
`sample_events.py`, and each one is labelled with how far to trust its format:

| Label | Meaning | Sources |
| --- | --- | --- |
| Documented | Field names come from the vendor's own reference or example | Proofpoint TAP, Windows, AWS CloudTrail, AWS SecurityHub, Cloudflare, Fortinet, Google Workspace, Palo Alto NGFW, Snowflake |
| Partly documented | Some field names are confirmed; the rest follow a third-party example or the commonly seen format | Entra, Cisco Firepower, vSphere, Abnormal Security, Claroty xDome, Epic, Okta, Palo Alto Prisma |
| Approximate | No usable reference could be read, so check it against a real log | Cisco UCS, Check Point, Netskope |

### Matched to CrowdStrike's parsers

Each sample is shaped for the CrowdStrike parser that handles its source. Its note names that parser,
and so does the `parser` entry in `sample_events.py`. The samples were compared with the 318 parsers
in the tenant on 9 November 2026, using each parser's own logic: how it recognizes its input, which
field holds its timestamp, and which fields set `event.action`. The parsers include no example events,
so this is a check against their logic, not a test run through them.

| Source | Parser | Format the parser expects |
| --- | --- | --- |
| Proofpoint TAP | `proofpoint-tap` | Three samples in the SIEM API schema: a delivered message with a phishing URL, a permitted click, and a message blocked for a malicious attachment. One event each, with `eventType` (such as `messagesDelivered`), which sets `event.action` |
| Windows | `microsoft-windows` | Native Windows event XML (Raw mode) |
| Entra | `microsoft-entra-id` | Azure Monitor sign-in record |
| Cisco Firepower | `cisco-firepower` | `%FTD` syslog line (Raw mode) |
| vSphere | `vmware-vcenter` | vCenter `vpxd` syslog with its bracketed `Event [...]` format (Raw mode) |
| AWS CloudTrail | `aws-cloudtrail` | CloudTrail record |
| AWS SecurityHub | `aws-security-hub` | Finding in AWS Security Finding Format |
| Abnormal Security | `abnormal-emailsecurity` | Threat message |
| Check Point | `checkpoint-ngfw` | Log Exporter JSON |
| Claroty xDome | `claroty-xdome` | Alert event with `alert_id`, `event_id` and device fields |
| Cloudflare | `cloudflare-waf` | Firewall events record, with `Datetime` and `Action` |
| Epic | `epic-ehr` | Syslog carrying Epic's `EventLog` XML and `Mnemonics` (Raw mode) |
| Fortinet | `fortinet-fortigate` | key=value syslog (Raw mode). The parser has no JSON input |
| Google Workspace | `google-workspace` | Admin Reports activity |
| Netskope | `netskope-sse` | REST API event |
| Okta | `okta-sso` | System Log event |
| Palo Alto NGFW | `paloalto-ngfw` | PAN-OS positional CSV traffic log (Raw mode) |
| Palo Alto Prisma | `paloalto-prisma-access` | GlobalProtect log with `LogType`, `EventName`, `SourceUser` and `SourceAddress` |
| Snowflake | `snowflake-audit` | `LOGIN_HISTORY` row |
| Cisco UCS | None | No CrowdStrike parser is available, so NG-SIEM won't parse it |

**A sample still isn't guaranteed to parse.** The comparison was with the parsers' logic, and parsers
are updated. To check a sample, send it and look at the parsed fields in Advanced Event Search.

**Parser names:** Falcon rejects a clone whose parser name it doesn't recognize. A sample can only be
sent through a connector that uses a parser your tenant has.

**Text formats:** samples for sources that send text (Windows, Cisco UCS, Cisco Firepower, vSphere,
Epic, Fortinet and Palo Alto NGFW) are in their native format. Selecting one switches the send mode
to Raw.

### Proofpoint samples

The three Proofpoint samples follow the [SIEM API](https://help.proofpoint.com/Threat_Insight_Dashboard/API_Documentation/SIEM_API)
message and click event schemas. The SIEM API only returns messages that contained a threat, so each
message has a `threatsInfoMap` entry: `threatID`, `threatUrl`, `threatType`, `classification`,
`threatStatus`, `threatTime`, `threat` (the condemned URL or attachment hash), `campaignId`, `actors` and
`detectionType`. The click sample has `threatID` and `threatURL` at the top level, as documented, plus
`threatType: "url"`. That field isn't in the click schema, but every click threat is a URL.

**Synthetic, and obviously so:** threat, campaign, message and click IDs read
`NGSIEM-LogTester-TEST-THREAT-<random>` and so on, with a new random suffix each time a sample is loaded.
`threatURL` and `threatUrl` follow Proofpoint's documented TAP Dashboard path
(`.../threat/u/<threatID>`), end in the same threat ID as `threatID`, and use the reserved host
`threatinsight.proofpoint.example`, so they point to no real detection. Sender user parts are hashed,
as the API does. Attachment hashes are of a harmless test string.

**Values the parser expects:** Proofpoint documents `threatType` as Attachment, URL or Message, and
`classification` as Malware, Phish, Spam, Impostor or TOAD, but its own examples mix cases. The samples use
lower case (`url`, `attachment`, `phish`, `malware`). That's what CrowdStrike's `proofpoint-tap` parser
compares (it adds the `malware` category only for `classification = "malware"`), and what CrowdStrike's
rule templates filter on (`threatsInfoMap.threatType="url"`). The parser copies `threatType` into
`threat.enrichments[].indicator.type`, and the threat ID and link into `threat.indicator.id`,
`rule.id` and `rule.reference`.

## Correlation rules

The app reads your tenant's configured correlation rules
(`GET /correlation-rules/combined/rules/v1`) and CrowdStrike's built-in rule templates
(`/correlation-rules/queries/templates/v1` and `/correlation-rules/entities/templates/v1`). This needs
the **Correlation Rules: Read** scope. Without it, the app still sends logs, but the page shows that
rules couldn't be checked, and the forensic log records that the submission wasn't screened.

**Configured rules by default, templates on request:** the app loads only the rules configured in
your tenant, which takes one API call. CrowdStrike's templates can run to well over 1,000, need many
calls and can take 15 seconds or more, so they load only when you choose **Load samples for
CrowdStrike rule templates** under the sample dropdown. Once loaded, template samples join the dropdown
and the live check, and the same button hides them again. Submitting never loads the templates, because
templates can't fire.

**Keeping rules current:** the server re-reads configured rules every `RULE_REFRESH_MINUTES` (default
15, `0` turns it off). The page checks once a minute whether they changed (no Falcon call) and reloads
the rule samples, keeping your selection. A submission always re-reads configured rules if the stored
copy is over a minute old, so a rule just enabled in Falcon is checked before anything is sent.
**Reload rules** in the rule check panel re-reads them immediately. Templates are cached for 15 minutes.

### Parser simulation

The rule check and the generated samples use the connector's real parser. The app reads the parser
definition from the tenant (**NGSIEM Parsers: Read**), caches it under `cache/parsers`, and runs it on
the log with a simulator that interprets the parser language: case and match blocks, filters, `:=`
assignments, regex extraction, and functions such as `parseJson`, `kvParse`, `parseCEF`, `parseCsv`,
`parseXml`, `replace`, `lower`, `coalesce`, `format`, `splitString` and the array functions. All 318
parsers in the tenant read without errors.

The result is a predicted parsed event: tags such as `#Vendor` and `#event.dataset`, ECS fields such as
`event.reason`, and the `Vendor.` fields. Hover over the **(i)** icon next to the rule check badge to
see it. Some things can't be simulated, such as lookup files (`match(file=...)`), IP geolocation or
an unfamiliar function. The fields those set are shown as unknown instead of being guessed, and a rule
that depends on them is marked **Can't fully check**.

**Why "Can't fully check":** hover over the **(i)** icon next to that badge, or next to a rule's
verdict, to see the reasons. They are:
- the query uses something the check can't evaluate, such as `correlate()`, `defineTable()`,
  `ioc:lookup()`, a lookup file, or a filter after aggregation;
- a condition depends on a field the parser sets with a lookup file or a function the simulation can't run;
- no parser is known, because no connector is selected and the rule's vendor has no parser in the tenant;
- only fields the parser sets for every log (such as `#Vendor`) matched, so nothing in the log was tested.

### Rule templates in the dropdown

For each rule a third-party log could trigger, the dropdown has a generated log:

- **Grouped by vendor and product,** such as "Okta / Okta SSO". Templates that span several vendors
  are grouped by their vendor list, as "Multiple sources".
- **Labelled by source:** configured, configured but not enabled, or CrowdStrike template. A template
  that one of your configured rules was created from is listed once, as the configured rule.
- **Built against the real parser.** The generator works backwards from the rule's conditions through
  the parser's logic, such as "`event.reason` is copied from `Vendor.classification`" or "`event.action`
  is `clicks-permitted` when `Vendor.eventType` is `clicksPermitted`", to the raw fields the log needs.
  It starts from the vendor's sample events (Proofpoint has delivered, clicked and blocked events), or from a
  skeleton in the parser's format. Syslog lines are built from the parser's own extraction patterns,
  JSON strings inside fields are written as JSON text, and Windows XML is edited in place. It then
  simulates the parser and re-runs the check, trying other ways of producing a field until the rule
  matches. A rule that needs several events gets enough of them.
- **Never silently incomplete.** A sample the check doesn't expect to fire its rule is labelled
  "incomplete" in the dropdown, and the note says which conditions couldn't be placed and why.
- **Rules over Falcon sensor data get no template,** because no third-party log can trigger them.

All the page's dropdowns open a scrollable, left-aligned list in which long names wrap rather than
being cut off. The sample list also has a filter box. It matches every word you type, in any order and
ignoring case and punctuation, against option and group names: `okta failed`, `aws console` and
`paloalto` all work.

The note under the dropdown names the rule a template was built for and gives the check's verdict.

### Live check

As you edit the log, change the send mode or pick a connector, the panel under the log window
estimates which rules the submission would match. Each rule shows one of these verdicts:

| Verdict | Meaning |
| --- | --- |
| Likely to match | Every checkable condition is met, including at least one on the log's own fields |
| Needs more events | Matching events were found, but the rule needs more of them |
| Can't fully check | Some conditions depend on the parser, or the query uses something the app doesn't evaluate |
| Unlikely to match | At least one condition isn't met |
| Not applicable | The rule runs on Falcon sensor data |

The badge summarizes the result: whether enabled rules will probably fire, whether templates would
match if enabled, or whether nothing is likely to trigger. The panel lists likely matches, rules
needing more events, your configured rules that can't be fully checked, and the selected template's
own rule. Other templates that can't be fully checked are only counted, so they don't flood the list.

Each listed rule expands to show its conditions, what the log has, and what each check was based on.
Suggestions name the raw field to add or change, catch case mismatches and near-miss field names,
and say how many events are still needed. When a rule has `case` branches, suggestions follow the
branch closest to passing.

**Accepting a suggestion:** a suggestion the app can carry out has an **Apply** button, and a rule with
several has **Apply all suggestions**. The app works out the change the same way it builds samples,
back through the connector's parser to the raw field that produces the value (for example, setting
`classification` so that the parser gives `event.reason = phish`). It edits the log in the log window,
keeping everything else, then re-runs the check and says whether the rule now matches. **Undo** puts
the log back. "Send at least N events" copies the event into a JSON array of N. Suggestions about the
connector rather than the log, such as a different `#Vendor`, have no button. Applying a suggestion
only changes the text in the page; nothing is sent until you click **Clone connector and send log**.

**Which parser is assumed:** the selected connector's parser. With no connector selected, the
parser the selected sample or template was written for is used instead.

### Acknowledgement

If the submission will probably trigger an enabled configured rule, the app stops before cloning
anything and shows those rules in a dialog, grouped by vendor and product, each expandable. Nothing is
sent until you tick the acknowledgement and choose Proceed. Cancel sends nothing. The server enforces
this too, so a submission that doesn't acknowledge every such rule is refused.

The forensic log records the check and the rules you acknowledged. CrowdStrike templates and rules
that aren't enabled never fire, so they don't need acknowledgement.

### Limits of the check

**This is an estimate, not NG-SIEM's evaluation.** Rules match on fields the parser produces, such as
`#Vendor`, `event.action` and `Vendor.*`, and the app only sees the raw log. Following CrowdStrike's
parsing standard, it assumes raw fields appear under a `Vendor.` prefix. It takes `#Vendor` from the
connector's parser, and assumes standard values for tags such as `#event.kind`. Its mappings for
common ECS fields such as `event.action`, and the way it reads text formats such as Windows XML,
vCenter `Event [...]` lines and Palo Alto CSV, follow the logic of the tenant's parsers as read on
9 November 2026 (see `field_model.py`). Parsers are updated, so these can drift.

- **Understood:** comparisons, regexes, wildcards, `in()`, `cidr()`, `case { }` branches,
  `array:contains()`, and event-count thresholds after an aggregation.
- **Not evaluated:** `correlate()`, `join()`, `defineTable()`, `match()`, lookups and `test()`.
  Fields only the parser creates show as unknown rather than guessed.
- **A match on parser tags alone,** such as `#Vendor`, is reported as "can't fully check", because it
  says nothing about the log.
- **The lookback window isn't considered,** so earlier events in the tenant may still count toward a
  threshold.
- **Coverage in practice:** in live testing against 1,628 rules, 253 needed Falcon sensor data, and
  most of the rest could only be judged "can't fully check". Treat "Unlikely" and "Can't fully check"
  as estimates, not guarantees.

## Parser field catalog and timestamps

`python catalog.py --out reports` reads every parser in the tenant (**NGSIEM Parsers: Read**) and writes
`reports/parser-field-catalog.json` and `.md` (git-ignored, because they describe CrowdStrike's
parsers). For each parser they list:

- the raw format, and what a log must satisfy for the parser to keep it (a `case` with no `*` clause, or
  a `match` with no `* => *` arm, drops anything that fits none of its clauses);
- each timestamp it reads, with its `parseTimestamp()` format and the branch it's read on. For
  `proofpoint-tap`: `Vendor.messageTime` for message events, `Vendor.threatTime` and
  `Vendor.clickTime` for click events, all as `yyyy-MM-dd'T'HH:mm:ss.SSSX`;
- the `event.dataset` and `event.action` values it sets, and under which conditions;
- every field it produces, with each way it's produced: copied from a raw field (named), set to a
  constant, extracted with a regex, or formatted, and the `case`/`match` conditions for each.

The simulation follows CrowdStrike's documentation for conditional evaluation: `case` clauses are tried
top to bottom until one returns the event, a `match` arm that drops the event falls through to the
next, `*` and `true` guards match every event, and `"*"` or `**` check that a field exists.

**Timestamps:** `parseTimestamp()` is checked the way NG-SIEM reads it: Java `DateTimeFormatter`
patterns (optional `[...]` sections, fractions up to 9 digits), the default ISO 8601 format, and the
epoch formats (`seconds`, `millis`, `unixtime` and so on). A timestamp that doesn't match leaves the
event in place with `@error`, and NG-SIEM falls back to the ingest time. Zone-less formats are treated as
parsed, because CrowdStrike's own parsers use them without a timezone. Generated samples are repaired
after they're built: every timestamp the parser reads on the log's branch is written in that parser's
own format. The simulated-event **(i)** tip shows each timestamp read, and any that wouldn't parse.

**Always current:** vendor samples fill in their timestamps each time you select one, and rule samples
are generated afresh on every selection, so every timestamp is the current time.

**Timezones:** a timestamp is written in the zone that lets NG-SIEM place it exactly:
- the parser's format includes a zone (`X`, `Z`, `z`): your system's local time with its offset, such
  as `2026-11-16T11:43:24-07:00`;
- the parser names a zone (`parseTimestamp(..., timezone="Asia/Tokyo")`): that zone;
- the log has a field the parser reads the zone from (`timezoneField=`, or FortiGate's `tz=`): your
  system's local time, with your system's timezone written in that field (`UTC-07:00`, `-0700`);
- otherwise the format has no zone and there's nowhere to state one, so the time is written in UTC,
  the zone NG-SIEM assumes.

If a parser reads the zone from a field and the log's value isn't a valid timezone, the simulation flags
the timestamp, and generated samples get your system's zone instead. Named zones need the `tzdata`
package on Windows; it's in `requirements.txt`.

## Missing data for rules one log can't fire

When you choose a rule sample that one generated log can't trigger, a **Missing data for this rule** panel
appears under the rule check. Each item has a dropdown of example values (2 or 3 where the app can offer
them) and a box for your own value. **Apply values** writes them into the log and re-runs the check.

| What the rule needs | What you choose | Examples offered |
| --- | --- | --- |
| `correlate()`: events from several sources joined on a shared value, such as a Proofpoint phishing URL that later appears as a Defender XDR `FileOriginUrl` | The shared value | Synthetic values that suit the field: URLs, IPs, users, hosts, files, hashes |
| `ioc:lookup()`: an indicator in CrowdStrike's live threat intelligence | An indicator | Up to 3 real indicators from your Falcon Intelligence, of the type and confidence the rule asks for (needs Indicators: Read). Synthetic values can never match live intelligence |
| `match(file=...)`: a value listed in one of your lookup files | A value from that file | None: enter one from the file |
| An aggregation threshold, such as `count(as=hits) \| hits >= 5` or a `sum()` | The number of events, or the total | Values at and above the threshold |
| Any other condition the log doesn't meet | The field's value | Synthetic values that meet the condition, such as the alternatives of a regex |

**correlate() rules** get a sample for the source you're testing, built from that source's part of the
rule and labelled "Needs more events". When you apply the shared value, the app writes it into this
log and builds a **companion event** for each other source, through that source's parser. It also fills
the fields the rule reports for that source (its `include:` list) with synthetic values. Each companion
names the parser it needs and your connectors that use it. **Load into the log window** switches to that
connector and loads the event. Send the events in the order the panel gives, within the rule's time window.

Rules that use `defineTable()` or `selfJoinFilter()` depend on events already in NG-SIEM, so the panel
says so but offers no value.

## Verifying a submission in NG-SIEM

After a successful submission, **Verify in NG-SIEM** searches NG-SIEM (repository `search-all`) for the
submission's events, using a distinctive piece of the log such as the sample marker and ID. It then:

- shows NG-SIEM's own parsed event;
- compares it with the simulation (fields that matched, differed, or appear in only one);
- re-runs the rules the check flagged, and the rule a sample was built for, against NG-SIEM's parsed event.

New events can take a few minutes to become searchable, so the button can be pressed again. It needs
the **NGSIEM: Write** scope, because starting a search is a write call even though searches only read
data. The result is recorded in the forensic log as `submission_verified`. Only submissions made since
the app started can be verified.

## Pull connectors

A pull connector has no ingest URL, so its clone is a push connection built from the generic HEC
connector in the catalog, using the pull connector's exact parser. The pull connector, its vendor
credentials and its config aren't touched or copied. The app:

1. Reads the pull connector's current parser and records it as `source_parser_stored`.
2. Finds the one push connector in the catalog named like HEC or HTTP Event. With none or several,
   it stops before cloning and lists the candidates.
3. Creates the clone, then gets its ingest token and URL.
4. Reads the clone back and confirms its parser matches exactly. If not, nothing is sent.
5. Sends the log, then deletes the clone through the delete limiter below.

**This tests the parser, not the vendor pull.** A real pull may batch, split or wrap events before
they reach the parser, so paste the log in the shape the parser would receive it.

## Delete limiter

The app can only delete clones it created while running. `FalconClient.delete_connection`, its only
delete call, checks each delete before it reaches Falcon:

1. The ID must be on the in-memory list of clones this run created. Any other ID is refused.
2. The connector is read first, and its name must exactly match the name given to the clone. If the
   name differs, the delete is refused. If the read fails, nothing is deleted and the app retries.
3. An ID comes off the list once deleted, so it can't be deleted twice.

A refused delete isn't retried. It fails the submission, names the connector, and adds a
`clone_delete_refused` record to the forensic log.

**Limits:**

- The limiter only controls this app. The API scope allows deleting any connector, so anyone with
  the client secret can still do that outside the app. Keep `.env` private, use a dedicated API client,
  and rotate the secret if it may have been exposed.
- Anyone who can edit the source can remove the limiter, so restrict who can change the installed copy.
- After a crash or restart the list is empty, so the app can't delete a clone left behind. Remove
  it by hand. The forensic log shows it as a `clone_created` with no `clone_deleted`.

## Forensic log

Every submission is appended to `logs/forensic.jsonl` in the application directory, including
rejected input. The app only appends to this file and never rotates or deletes it. Set
`FORENSIC_LOG_PATH` to store it somewhere else.

See [samples/forensic-log-sample.jsonl](samples/forensic-log-sample.jsonl) for an example, generated
against the mock API. Each line is one JSON record, and a `submission_id` links the records of one
submission:

| Event | Contents |
| --- | --- |
| `submission_started` | OS user, client address, API client ID, Falcon URL, connector ID, send mode, the Falcon LogScale Collector settings if they applied, the sample or rule template ID if unedited, the saved custom log ID and name if unedited, the correlation rule check (checked or unavailable, how many rules, and the rules you acknowledged), the full submitted log and its SHA-256 |
| `source_parser_stored` | Pull connectors only: the source connector ID and its parser |
| `clone_created` | Clone ID, name, parser, source type, and the catalog connector it was built from |
| `clone_delete_refused` | Clone details and why the delete limiter refused. Followed by `clone_delete_failed` |
| `clone_deleted` or `clone_delete_failed` | Clone details, and the error if it failed |
| `submission_finished` | Outcome, message, source connector, clone, and the verbose log |
| `custom_log_saved` or `custom_log_deleted` | OS user, operator sign-in, client address, the entry's ID, name and send mode, and the log's length and SHA-256 |
| `settings_changed` | OS user, client address, and the settings that changed. A new logo is recorded by file type, size and SHA-256 |

- Records are flushed to disk as they happen, so a crash still leaves a trail of any clone it
  stranded. A `clone_created` with no matching `clone_deleted` is a clone to check for.
- If `submission_started` can't be written, the submission stops before anything changes in the tenant.
- Tokens and credentials are masked, but **submitted logs are stored in full and in plain text**.
  Restrict access to this file if your logs can contain sensitive data.
- Log entries over 20,000 characters are truncated in the verbose log. `submitted_log` never is.
- The file is append-only by convention, not tamper-proof. Anyone with write access can edit it.

## Behavior to know about

- **The source connector is inferred.** The API doesn't return `connector_id` when reading a
  connection, and creating one requires it. The app looks in the connector catalog for one push
  connector that matches, trying vendor and product, then parser, then the generic HEC connector.
  If it can't narrow that to one, it stops before cloning and lists the candidates in the message.
- **Enrichment isn't copied.** The API doesn't return a connection's enrichment settings, so clones
  use host and user enrichment on, the same as the console default. Change `enable_enrichment` in
  `workflow.py` to turn it off.
- **The clone is deleted right after the POST.** The app doesn't wait for the log to finish processing.
- **Tokens are used once and discarded.** They are never stored or displayed.
- **Success means the ingest endpoint accepted the log.** It doesn't confirm the parser produced the
  fields you expected. Check that in Advanced Event Search.

## Send modes

| Mode | Target | Body |
| --- | --- | --- |
| HEC event (default) | The ingest URL as returned | `{"event": <your log>}`. JSON only |
| Raw | The ingest URL plus `/raw` | Your log, unchanged. JSON or plain text |
| XML | The ingest URL plus `/raw` | XML, as `application/xml`. JSON objects are converted, XML is sent unchanged |

In Raw mode, anything that isn't a JSON object or array of objects is sent as plain text, including
JSON with a typo. The page warns you when this will happen, and the verbose log records it.

In XML mode, each JSON object becomes one XML document on its own line: `{"user": "alice", "tags": ["a", "b"]}`
is sent as `<event><user>alice</user><tags>a</tags><tags>b</tags></event>`. Keys that aren't valid
element names have invalid characters replaced with `_` (and a leading `_` added if needed). A log that
isn't JSON must be one well-formed XML document; it is sent unchanged. DOCTYPE and ENTITY declarations are
refused. The rule check and parser simulation run on the XML the parser will receive.

## Falcon LogScale Collector simulation (Windows events)

Hosts that ship Windows event logs with the Falcon LogScale Collector don't send bare event XML. The
collector's Windows Event Log source (`type: wineventlog`) adds `@collect.*` metadata and, depending
on its `format` setting, `windows.*` fields. **Send Windows event XML as the Falcon LogScale Collector
would**, under **Send as** and on by default, sends Windows event XML the same way.

It applies when the log is Windows event XML: one `<Event>` document with `System/EventID`, or one per
line. Other logs are unaffected. The rule check and parser simulation see the same fields.

| Collector format | `@rawstring` | Fields added besides `@collect.*` |
| --- | --- | --- |
| `renderFieldsWithXML` (collector default) | The rendered event message | `windows.<System property>`, `windows.EventData.<name>`, `windows.XML` |
| `renderFieldsOnly` | The rendered event message | `windows.<System property>`, `windows.EventData.<name>` |
| `xmlOnly` | The event XML | None |
| `xmlWithMessage` | The event XML | `windows.Message` |

Every event gets `@collect.host` (the event's `Computer`), `@collect.id`, `@collect.source_name` (the
source name box, `windows_events` by default), `@collect.source_type` (`wineventlog`),
`@collect.timestamp`, `@collect.timezone`, `@collect.timezone_offset` and `@collect.channel` (the
event's `Channel`). System properties are `Provider`, `EventID`, `Version`, `Level`, `Task`, `Opcode`,
`Keywords`, `TimeCreated`, `EventRecordID`, `ProcessID`, `Channel` and `Computer`, unrendered (a Level
of 4, not "Information"). `UserData` values are sent as `windows.EventData.<name>`, as the collector does.

- **Message:** taken from `<RenderingInfo><Message>` when the XML has one. Otherwise the tool renders
  messages Microsoft documents (Service Control Manager 7036, used by the built-in sample) and falls back
  to the XML, which is what the collector does when a message can't be rendered.
- **How it's sent:** the collector ships through LogScale's own ingest API. The tool sends through the
  cloned connector's HEC event endpoint instead: one JSON object per event, with the message or XML as
  `event` (which becomes `@rawstring`), the collector's fields in `fields`, and `time` from
  `TimeCreated`. This happens in every **Send as** mode, because the `/raw` endpoint can't carry fields.
- **Forensic log:** `submission_started` records the collector settings used.

**Not documented, so chosen here** (check them against a real collector's events, for example with
**Verify in NG-SIEM**):

- `@collect.id`: the metadata reference calls it "The unique ID of the collector"; the Windows source
  page calls it a unique identifier for the event. The tool uses a stable ID per installation.
- `@collect.timestamp` is sent as epoch milliseconds and `@collect.timezone_offset` as `+HH:MM`.
- Whether NG-SIEM keeps `@`-prefixed names given in HEC `fields` exactly as the collector's own
  ingest API does.

Sources: [Log Collector Metadata](https://library.humio.com/falcon-logscale-collector/log-collector-metadata-list.html),
[Windows Event Log Source](https://library.humio.com/falcon-logscale-collector/log-collector-config-common-source-windows.html),
[Sinks](https://library.humio.com/falcon-logscale-collector/log-collector-config-common-sinks.html) and
[Ingesting with HTTP Event Collector (HEC)](https://library.humio.com/logscale-api/log-shippers-hec.html).

## Tests

The tests run against `tests/mock_falcon.py`, a stand-in built from CrowdStrike's published API
models. They don't contact a real tenant.

```bash
.venv\Scripts\python.exe -m pytest tests
```
