# TrellixConnDoctor

*[Leia em Português](README.pt-BR.md)*

**Native, zero-dependency connectivity diagnostic for the Trellix/McAfee ePO SaaS agent.**

Runs locally on the affected machine — no install, a single command, Windows or Linux — and answers the question that matters most when an endpoint "disappears" from the console: **is this an OS failure, or a real network block?** And it goes one step further than any tool available today: **is the agent actually exchanging packets with the right destination right now, or does it only look like it is?**

---

## The story behind it

This started from a real incident: 108 servers belonging to a client (a government environment) stopped reporting EDR telemetry within minutes, with no obvious error. The first question any SOC asks in that moment is "is it network, or is it the agent?" — and Trellix's official answer to that question is just a list of ports and URLs in a KB article (000010077) and an allow-list doc (EDRF). No tool, from any EDR vendor, actually tests that list from the endpoint and confirms real communication.

So we built one. And partway through, while analyzing a real packet capture (`tshark`, filtering by TLS SNI) from a healthy agent, we discovered that **two of the officially documented ports/hosts were not what the real agent actually used** — the real channel (`<tenant>-hx-agent-1.hex01.apps.xdr.trellix.com`, routed via SNI `agentMSG.` and `sfServer.`) and an on-demand file-reputation endpoint (`amcore-ens.rest.gti.trellix.com`) appear in no official Trellix documentation. That explained why "by-the-book" connectivity tests kept reporting healthy even when the real channel was silent.

The project was built and field-tested by a pair of engineers testing Windows and Linux in parallel — every bug found (service names different from documentation, DXL running with no process of its own, a privilege-related false negative on Linux) came from real testing on real machines, not assumption. Internally, during development, the project was affectionately nicknamed **TrellPCMix** in honor of that pair — we keep that on record here as part of the story, even though the public name is more descriptive.

We're open-sourcing this because we believe any Trellix customer in the world — and Trellix's own engineering/support teams, for faster connectivity-ticket triage — benefits from a tool that proves real communication instead of inferring it from symptoms.

## What it does

1. **Local components** (Agent/ePO, EDR/HX, DXL Client): presence via service, process, OR installed file (several of these components run with no service/process of their own — DXL is a plugin loaded inside the agent's main process, for example).
2. **Cloud endpoints**: DNS, TCP, and REAL TLS certificate-chain validation (does not accept any certificate — that would mask a real MITM/inspection proxy) for every officially documented endpoint (KB 000010077 + EDRF) **plus** the two undocumented endpoints discovered through packet analysis.
3. **REAL communication validation** (on by default): finds the real process for each component, correlates it against its active network connections over a time window, and only declares a confirmed failure if the window exceeds that module's typical check-in interval — avoiding false alarms from a test window that's just too short. Forces an immediate Agent/ePO check-in via `cmdagent` so it doesn't have to wait on the natural cycle (up to 60 min by factory default).
4. **Automatic tenant detection**: no pre-registered customer list — reads the Trellix SaaS tenant code (`hex` + 6 characters pattern) directly from the already-installed agent's files. Works on any tenant worldwide, including a test machine outside any domain.
5. **Automatic packet capture (pcap)** on any endpoint that fails, for auditable Wireshark evidence.

## Requirements

- **Windows**: PowerShell, run **as Administrator** (required for packet capture via `pktmon`).
- **Linux**: bash, `root` or passwordless `sudo` configured (required for `tcpdump`, and for real PID↔socket correlation via `ss -tnp`, which on Linux cannot see another user's processes without elevated privilege).

Running without elevated privilege is blocked on purpose — we'd rather stop with a clear instruction than return a partial result that looks complete.

## Usage

### Windows
```powershell
.\TrellixConnDoctor.ps1                                          # main command - auto-detects everything, ~60s
.\TrellixConnDoctor.ps1 -TenantCode hexabc123                     # force a specific tenant
.\TrellixConnDoctor.ps1 -Region eu001 -SocRegion eu-central-1     # force a region (Frankfurt in this example)
.\TrellixConnDoctor.ps1 -CaptureSeconds 300                       # monitor real communication for longer
.\TrellixConnDoctor.ps1 -SkipValidateComm                         # skip communication validation, faster
```

### Linux
```bash
sudo ./trellixconndoctor.sh                                   # main command - auto-detects everything, ~60s
sudo TENANT_CODE=hexabc123 ./trellixconndoctor.sh              # force a specific tenant
sudo ./trellixconndoctor.sh <hx_host> 443 eu001 eu-central-1   # force host/port/region manually
sudo CAPTURE_SECONDS=300 ./trellixconndoctor.sh                # monitor real communication for longer
sudo SKIP_VALIDATE=true ./trellixconndoctor.sh                 # skip communication validation, faster
```

Output: colorized console + structured JSON (`C:\ProgramData\trellix_diag\` on Windows, `/var/log/trellix_diag/` or `/tmp/trellix_diag/` on Linux).

## For support/triage engineers

If you handle Trellix/McAfee connectivity tickets (whether on the customer side or inside Trellix itself), asking the user to run this script and paste the JSON output gives you, in a single run: the status of all 3 local components, the status of every cloud endpoint with real TLS validation, and proof (or refutation) of real communication — without the back-and-forth of asking them to run `telnet`/`Test-NetConnection` endpoint by endpoint.

## Known limitations

- Real-communication correlation depends on the agent's process having a name/PID the OS can recognize at run time.
- The HX messaging endpoint (`hx_agent_msg`) was confirmed through reverse engineering of real traffic, not official documentation — it may change across future Trellix agent versions. Please open an issue if it stops matching.
- Requires privileged execution (see Requirements) — by design, not as an implementation limitation.

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

Independent project, not affiliated with or endorsed by Trellix/Musarubra. Built from official public documentation (KB 000010077, EDRF) and reverse engineering of real network traffic for diagnostic purposes.
