# TrellixConnDoctor

*[Leia em Português](README.pt-BR.md)*

Native connectivity diagnostic for the Trellix/McAfee ePO SaaS agent. Runs directly on the affected machine, nothing to install, one command, Windows or Linux. It answers the annoying question every SOC asks when an endpoint drops off the console: is this a system problem, or is the network actually blocking something? And it tries to go a step further: is the agent actually exchanging packets with the right destination right now, or does it just look like it is?

---

## Why this exists

We ran into a field case where several servers stopped reporting EDR telemetry out of nowhere, with no visible error anywhere. The obvious question is "is it network or is it the agent" - and Trellix's answer to that is a list of ports and URLs buried in a KB article (000010077) and an allow-list doc (EDRF). No tool, from any EDR vendor, actually tests that list from the endpoint to confirm real communication, so we were stuck not knowing if it was a network block or something on the agent side.

So we built it. While analyzing a real packet capture from a healthy agent (tshark, filtering by TLS SNI), something odd showed up: two of the ports/hosts on the official list weren't what the agent actually used. The real channel (`<tenant>-hx-agent-1.hex01.apps.xdr.trellix.com`, routed via SNI `agentMSG.` and `sfServer.`) and an on-demand file-reputation endpoint (`amcore-ens.rest.gti.trellix.com`) show up in no official documentation. That explained why "by-the-book" connectivity tests kept coming back green even when the real channel was dead.

With support from Chrystian Lopes ("Crico") and Rodrigo Leite ("Milk"), who tested it in parallel on real machines, Windows and Linux, almost every bug we found came from that - service names that didn't match documentation, DXL running with no process of its own, a privilege-related false negative on Linux that only showed up when comparing a run with and without sudo. During development the project picked up the nickname TrellPCMix, after the two of them - keeping that on record here.

We're open-sourcing it because we think any Trellix customer benefits from a tool that proves real communication instead of guessing from symptoms - and so does Trellix itself, for faster connectivity-ticket triage.

## What it does

1. **Local components** (Agent/ePO, EDR/HX, DXL Client): checks presence via service, process, or installed file. Several of these components have no service/process of their own - DXL, for example, is a plugin loaded inside the agent's main process.
2. **Cloud endpoints**: DNS (queries A and AAAA explicitly - some resolvers silently drop a working IPv4 when an unrouted IPv6 is "configured"), TCP with explicit RST/timeout/unreachable classification, IPv4-preferred connect with a real timeout (no hanging on a dead IPv6 path), and real TLS certificate-chain validation with handshake-depth tracking (did we get a response at all, did we get a certificate, did the chain validate) for every documented endpoint (KB 000010077 + EDRF) plus the two undocumented endpoints found through packet analysis.
3. **MITM/SSL-inspection detection**: flags when a certificate's issuer matches a known inspection-proxy product, or doesn't match any recognized public CA - a chain can validate (because a corporate CA is trusted locally) while still not being the real Trellix server.
4. **Explicit attribution per failure**: synthesizes DNS/TCP-category/handshake-depth into a plain verdict - client-side network, Trellix's side, or indeterminate - plus automatic traceroute and packet capture on any failing endpoint.
5. **Real communication validation** (on by default): takes a baseline snapshot *before* forcing a check-in, then samples each component's actual connections on an adaptive schedule (dense right after the trigger, normal after) so a short-lived connection isn't missed between samples. Only declares a confirmed failure if the window exceeds that module's typical check-in interval with real margin - so a too-short test doesn't trigger a false alarm. Also runs an unbiased sweep of every process against every known Trellix IP, re-resolving DNS periodically during the window - these cloud endpoints sit behind round-robin load balancers, and the agent's own DNS lookup can land on a different IP than ours did.
6. **Forces an immediate Agent/ePO check-in** via `cmdagent` instead of waiting on the natural cycle (up to 60 min by default) - and monitors the command's actual output (not just its exit code) to catch a silently-wrong switch instead of assuming success.
7. **Agent identity/health**: installed product versions, GUID presence (a missing GUID can mean the agent is invisible to the cloud side even with perfect network health - this happened in a real incident), local certificate expiry, most recent local log activity.
8. **Automatic tenant and region detection**: no pre-registered customer list - reads both the Trellix SaaS tenant code and the Agent Handler region (`usw001`, `eu001`, etc) directly from the already-installed agent's files. Found through real field testing: one tenant's real region didn't match our hardcoded default - these are genuinely different IP pools, not round-robin members of the same region, so testing the wrong region means testing infrastructure that's irrelevant to that tenant. Works on any tenant, including a test machine outside any domain.
9. **Plain-language summary** at the end of the report - OK/failure/inconclusive per module with the likely cause, so support staff don't have to read the full technical report to know if something's wrong.
10. **OS detection + real per-service architecture**: identifies distro/version/kernel (Linux) or Windows version/build, and spells out how each component actually runs - service names confirmed against official Trellix documentation (`mcafee.ma.service`/`macmnsvc` for the Agent, `xagt.service` for EDR/HX), and the non-obvious DXL case: on Linux it can be client role (plugin inside the Agent's own process, no service of its own) or broker role (dedicated `dxlbroker` service) - on Windows it's always a DLL plugin inside `mfemms`. Without this, "service not found" reads like an error when really that component never had a service of its own to begin with.

## Requirements

- **Windows**: PowerShell as Administrator (needed for packet capture via `pktmon`).
- **Linux**: bash, root or passwordless sudo (needed for `tcpdump` and for real PID↔socket correlation via `ss -tnp`, which without privilege can't see another user's processes).

Running without privilege is blocked on purpose. We'd rather stop with a clear message than hand back a partial result that looks complete.

### Linux compatibility

The goal is to run wherever Trellix/McAfee Agent itself is officially supported, per Trellix's own platform documentation - not on every possible Linux variant. In practice that means:

- **Works**: any mainstream systemd + glibc distro - RHEL/CentOS/Rocky/AlmaLinux, Ubuntu, Debian, SUSE, Amazon Linux, Oracle Linux. This covers essentially every real-world Trellix Agent for Linux deployment.
- **Needs**: bash 4+ (associative arrays, `/dev/tcp`), glibc (`getent ahostsv4`/`ahostsv6`), systemd (`systemctl` for service detection).
- **`traceroute`/`mtr`** are optional - the script uses whichever is installed and skips that step gracefully if neither is present.
- **Won't work**: Alpine/musl libc, BusyBox-only systems, non-systemd init (OpenRC, SysV), bash older than 4. These aren't platforms Trellix Agent itself targets for server deployment, so this isn't a priority gap - but if you hit it, open an issue.

## Usage

### Windows
```powershell
.\TrellixConnDoctor.ps1                                          # auto-detects everything, ~60s
.\TrellixConnDoctor.ps1 -TenantCode hexabc123                     # force a specific tenant
.\TrellixConnDoctor.ps1 -Region eu001 -SocRegion eu-central-1     # force a region (Frankfurt in this example)
.\TrellixConnDoctor.ps1 -CaptureSeconds 300                       # monitor for longer
.\TrellixConnDoctor.ps1 -SkipValidateComm                         # skip validation, faster
```

### Linux
```bash
sudo ./trellixconndoctor.sh                                   # auto-detects everything, ~60s
sudo TENANT_CODE=hexabc123 ./trellixconndoctor.sh              # force a specific tenant
sudo ./trellixconndoctor.sh <hx_host> 443 eu001 eu-central-1   # force host/port/region manually
sudo CAPTURE_SECONDS=300 ./trellixconndoctor.sh                # monitor for longer
sudo SKIP_VALIDATE=true ./trellixconndoctor.sh                 # skip validation, faster
```

Output: colorized console + JSON (`C:\ProgramData\trellix_diag\` on Windows, `/var/log/trellix_diag/` or `/tmp/trellix_diag/` on Linux).

## For support/triage people

If you handle Trellix/McAfee connectivity tickets, from either side of the desk, asking the user to run this and paste the JSON gives you, in one shot: status of all 3 local components, status of every endpoint with real TLS validation, and proof (or not) of real communication. No more going back and forth asking them to run `telnet`/`Test-NetConnection` endpoint by endpoint.

## Limitations

- Real-communication correlation depends on the agent's process having a name/PID the OS can recognize at run time.
- The HX messaging endpoint (`hx_agent_msg`) was found through reverse engineering of real traffic, not official docs - it may change in a future agent version. Open an issue if it stops matching.
- Needs privileged execution (see Requirements) - a project decision, not a technical limitation.

## Credits

- **Claudio Silva** - Developer, Cybersecurity Specialist ([LinkedIn](https://www.linkedin.com/in/claudiosilvagd/))
- **Chrystian Lopes** ("Crico") - Senior Security Analyst, support and Linux field testing ([LinkedIn](https://www.linkedin.com/in/chrystianlopes-ctl/))
- **Rodrigo Leite** ("Milk") - Senior Security Analyst, support and Windows field testing ([LinkedIn](https://www.linkedin.com/in/rodrigo-leite-60b71149))

## License

MIT - see [LICENSE](LICENSE).

## Disclaimer

Independent project, not affiliated with or endorsed by Trellix/Musarubra. Built from official public documentation (KB 000010077, EDRF) and reverse engineering of real network traffic for diagnostic purposes.
