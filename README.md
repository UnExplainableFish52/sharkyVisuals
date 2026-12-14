# Sharky Visuals

A vanilla HTML/CSS/JavaScript workspace for investigating Wireshark CSV exports. No dependencies, build step, backend, accounts, telemetry, or runtime network requests. Capture contents stay in browser memory. Closing or clearing the workspace discards them.

## Open it

Extract the ZIP and open **index.html** in a current desktop browser. Keep `index.html`, `style.css`, `core.js`, `app.js`, and `recipes.js` together. Choose **Explore sample** for a clearly labeled synthetic example, then confirm its detected columns.

If your browser restricts local workers, serve the folder with Python:

```text
python -m http.server 8080
```

Open http://localhost:8080. Python is only a static file server; processing remains in your browser. Stop it with Ctrl+C. Node is only needed to run development tests. There is nothing to install.

For your subdomain, upload the five application files to the static document root. Include this README if you want the guide link to work. HTTPS is recommended for clipboard access. No hosting registration or deployment has been performed.

## Export from Wireshark

Use **File → Export Packet Dissections → As CSV**, include headings, and select **all captured packets** when you want the complete picture. Exporting only displayed packets restricts the observations. Keep original frame numbers; they refer back to the original capture even when the export is filtered.

Ordinary exports should include No., Time, Source, Destination, Protocol, Length and Info. You can map renamed columns before importing. Time can be numeric relative/epoch seconds or a parseable absolute timestamp; relative seconds are recommended. Localized ambiguous dates and time-of-day-only formats should be re-exported as relative seconds. Time filters use numeric seconds, including epoch seconds for absolute timestamps. Unix millisecond input is normalized to seconds internally; original CSV values remain available in packet details and CSV exports.

### Readable conversation times

The Conversations table shows **First seen (UTC)** and **Last seen (UTC)** for epoch timestamps, for example `2023-11-14 22:13:20.123 UTC`. Display precision is milliseconds; hover over a time to see the original exported value, including finer precision. Numeric values still drive sorting, filters, durations and analysis.

During column mapping, the **Timestamp format** selector defaults to Auto. `frame.time_epoch` means Unix seconds; `frame.time_relative` (or a header containing “relative”) means relative seconds. For a generic heading such as `Time`, Auto treats numeric magnitudes ≥100,000,000,000 as Unix milliseconds, magnitudes ≥100,000,000 as Unix seconds, and smaller values as relative seconds. The first valid timestamp determines the numeric interpretation for the import. Date strings parse as absolute times using the browser's date parser; include an explicit timezone for unambiguous results.

Automatic magnitude detection is a convenience, not proof of a timestamp's meaning. Override it with **Unix epoch seconds**, **Unix epoch milliseconds**, or **Relative seconds since capture start** when necessary, particularly for dates near 1970 or long relative captures. Relative capture times retain relative-second column labels because no calendar date is known. To change interpretation, re-import the CSV and choose the desired format.

For a richer CSV, use this **single-line** TShark command in PowerShell or a shell. Replace the input and output paths as needed:

```text
tshark -r capture.pcapng -T fields -E header=y -E separator=, -E quote=d -E occurrence=f -e frame.number -e frame.time_relative -e ip.src -e ipv6.src -e ip.dst -e ipv6.dst -e _ws.col.Protocol -e frame.len -e _ws.col.Info -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport -e tcp.flags -e tcp.stream -e udp.stream -e tcp.seq -e tcp.ack -e dns.qry.name -e dns.qry.type -e dns.flags.rcode -e http.host -e http.request.uri -e http.request.method -e http.response.code -e http.content_type -e tls.record.content_type -e tcp.analysis.retransmission -e tls.handshake.extensions_server_name -e dns.flags.response -e tcp.analysis.zero_window -e arp.opcode -e arp.duplicate-address-detected -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 > enriched.csv
```

Use PowerShell 7 for UTF-8 output. Legacy Windows PowerShell can produce UTF-16 through redirection; convert that file to UTF-8 before import. If your installed TShark rejects a field, consult `tshark -G fields` and omit that field. Rich HTTP metadata is available only when Wireshark can dissect that traffic. The first occurrence is used for repeated fields, so encapsulated traffic and multi-question DNS need verification in the capture.

References: [Wireshark exporting](https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html), [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html), [Nmap scan techniques](https://nmap.org/book/man-port-scanning-techniques.html).

## A fast daily workflow

1. Import and check mapped columns, row counts and warnings. Files up to **100,000,000 bytes** and **1,000,000 usable records** are accepted. Larger files are rejected rather than silently truncated. Browser memory and machine speed still determine practical capacity.
2. Read the timeline and dominant endpoints/protocols. Rankings show the top eight and the smallest group accounting for at least 80% of the selected metric. Endpoint shares count each source and destination observation, so endpoint totals can exceed captured bytes.
3. Optionally enter your actual local IPv4/IPv6 addresses or CIDRs, comma-separated. Direction totals classify local→external, external→local, local→local and other traffic. Private address space is not automatically assumed to be your network.
4. Click charts, endpoints or conversations to narrow the data. Filters combine with AND; comma-separated values within a field combine with OR. All views except capture-wide findings reflect the active packet scope. Conversation flow shows up to 100 packets from the current explorer page, in chronological order. Missing ports are marked with an asterisk and produce coarser grouping. Exported streams further distinguish sessions.
5. Enable investigation presets and inspect findings. Each opens matching evidence in the packet explorer. Clear filters to return to the whole capture. Findings remain capture-wide to preserve behavioral context.
6. Sort columns, search all imported rows, and page through results. Native Ctrl+F finds only rendered content. Endpoint/conversation tables show the top 100 for the selected sort; use address/port filters to narrow larger sets. Packet rows show all original exported fields in the detail dialog.
7. Copy frame numbers or an exact `frame.number in {...}` display filter into Wireshark. Missing frame numbers remain import-row references and are excluded from capture filters. Copying very large selections may generate large filters; narrow them first.
8. Export filtered original columns or save an HTML report with filtered summary, capture-wide findings, thresholds and evidence. CSV exports prefix formula-like cells to prevent spreadsheet execution. Reports are self-contained and contain potentially sensitive capture metadata; store them accordingly.

## What the checks mean

Thresholds are investigation defaults, **not validated intrusion-detection signatures**. Tune the exposed defaults to your environment and rerun analysis. Toggle presets to control visible findings; the engine computes all supported checks in one pass. Capabilities mean some supporting fields exist, not that every row is complete.

| Check | Default trigger / evidence |
| --- | --- |
| Port scan / host sweep | 20 distinct ports on a destination, or destinations on a port, within a sliding 60-second window. TCP initial SYNs are preferred; unclassified port-bearing traffic supports only fan-out inference. |
| SYN / connect-style patterns | Matching SYN→SYN/ACK→initiator RST, or handshake followed by teardown within 10 seconds; at least 20 distinct targets/ports in 60 seconds. Tuple, direction and available sequence/ack values are checked. Midstream captures, retransmissions and port reuse can reduce certainty. |
| FIN / NULL / Xmas / ACK probes | Corresponding low six TCP flag bits across at least 20 distinct destination/port pairs within 60 seconds. Legitimate ACK traffic can also fan out, so inspect context. |
| Discovery | ARP/ICMP observations from a source across 20 distinct destinations within 60 seconds. ICMP errors remain visible in packet search; no-response observations do not establish firewall state. |
| Periodic connections | At least 10 initial SYN connection observations over at least 60 seconds, mean interval ≥1 second, interval standard deviation / mean ≤0.15. Repeated tuple/sequence SYNs within 60 seconds are deduplicated. Legitimate jobs and agents commonly match. |
| Large asymmetric transfer | At least 10 MB captured frame bytes in one conversation direction and ≥5:1 directional ratio. This is neither application payload size nor proof of exfiltration. |
| HTTP response metadata | Successful response status with exported URI or content type. It is evidence of a response, not a reconstructed download or verified file. |
| DNS review | At least 5 names ≥80 characters; at least 50 unique names per source; or nonzero response codes on ≥50% of at least 10 DNS records. Query/response duplication affects ratios; this is a review aid, not a tunneling verdict. |
| Cleartext protocol | Observed HTTP, FTP/FTP-DATA, Telnet, POP3, IMAP or SMTP protocol metadata without TLS/STARTTLS annotation in that row. Port numbers alone are insufficient. Later upgrades and incomplete exports limit conclusions. |
| Connection health | Exported retransmission indicators; ≥5 RST packets making up ≥20% of flag-bearing conversation packets; or ≥3 SYNs with no SYN/ACK observed in that conversation. Capture loss and filtered exports are alternative explanations. |

Unavailable means missing evidence; no findings is not a guarantee of benign traffic. Info-derived TCP ports/flags are marked inferred in packet details. Explicit fields take precedence. The tool does not resolve names, query reputation feeds, identify a scanner vendor, prove malware, detect silent passive observation, decrypt traffic, reconstruct payloads, recover objects, or execute Wireshark filter syntax in the browser. It generates filters for use in Wireshark instead. PCAP/PCAPNG input is outside v1.

## Verification

Run `node --test tests/*.test.cjs` (or `npm test`) for CSV edge cases, normalization, IPv4/IPv6 network classification, grouping, filters, detectors, numeric ordering, safe CSV encoding, 100k-record aggregation, worker import/query/export/replacement, malformed input, and static interface checks.

An additional worker-path smoke check (`node scripts/verify-large.cjs`) imported a generated 95,638,863-byte file containing 90,000 packets and verified a paginated port-filter query. The observed run took about 5.6 seconds on the development machine; this is not a guarantee for other hardware or capture shapes.

Browser verification is left to your run and screenshots as requested. Test:

- Open `index.html`, load the sample, confirm columns; inspect SYN/RST evidence and periodic starts.
- Try `samples/standard.csv` and `samples/enriched.csv`; compare field availability.
- Click a timeline bar/protocol/endpoint/conversation; inspect active filters, matching counts and reset.
- Sort frames/time/bytes in both directions; search for text on another page and inspect packet details.
- Tune thresholds, disable rules and rerun. Check unavailable detectors using a minimal CSV.
- Copy frame references; open CSV and HTML report exports; verify report evidence matches the original frames.
- Import a real file, cancel during processing, then replace it. No cancelled import should update the workspace.
- Disconnect the network after opening the page: analysis should continue. Check a narrow window, keyboard controls, focus visibility and reduced-motion behavior.

## Files

`index.html` is the interface, `style.css` is the dark theme, `app.js` owns interaction and worker orchestration, and `core.js` contains pure parsing/analysis functions shared by browser and tests. Workers are created from the bundled source through a Blob URL so no worker script fetch is needed when opening a local file. Hosts with restrictive Content Security Policy must permit same-origin scripts and `worker-src blob:`. Capture content is always escaped before HTML rendering. No application data is persisted to localStorage or IndexedDB.


## Blue-team filter reference

The section below Packet explorer contains 25 searchable recipes, grouped by hostnames/web, TCP/scanning, server/discovery, and exposure/reliability. Each includes a description, required fields, a Wireshark display expression, and independent **Check CSV**, **Copy filter**, and **View packets** controls.

**Check all 25** defaults to the whole imported capture. Choose **Current filtered packets** to restrict counted evidence to the current explorer scope. Counts overlap and are never added into a total. Behavioral checks retain complete capture-wide conversation context before restricting the displayed evidence, so a one-direction filter cannot manufacture a missing handshake. The Check-all results are leads for review, not verdicts or risk scores.

Optional parameters target either endpoint IP and either TCP/UDP port. The hostname parameter applies to the exact-SNI recipe only. Required missing fields show **Unavailable**, rather than zero. Partial numeric evidence reports the evaluated count and partial coverage. Info-derived ports/flags are labeled where used. Exported field presence does not guarantee the original capture contains all relevant events.

**View packets** replaces the explorer selection with that result's checked scope and matching evidence, with normal sorting/pagination/export. Remove the recipe filter to return to its base scope; Reset filters returns to the whole capture. Changing parameters, scope, capture, thresholds, or current-scope packet filters invalidates corresponding counts. Report downloads include checked recipes, parameters, scope, and result identifiers.

**Copy filter** generates syntax for Wireshark. This site has no general Wireshark expression parser. Packet recipes select packet evidence; behavioral expressions are explicitly broader evidence filters. They cannot reproduce aggregation such as many distinct sources in 60 seconds or establish a missing handshake on their own. For the exact checked result, View packets and Copy Wireshark filter in the explorer copies the original frame-number selection.

The catalog includes TLS SNI/all and exact host, DNS queries/failures, HTTP hosts/errors/success metadata, SYN/SYN-ACK/RST, incomplete handshakes, SYN-reset scan patterns, TCP ports/host sweeps, UDP fan-out, many-source SYN activity, ICMP sweeps, ARP request/reply and duplicate warnings, cleartext protocols, retransmissions, zero windows, periodic starts, large asymmetric transfers, and unusual DNS names.

Fan-out and many-source checks default to 20 distinct targets/sources within 60 seconds, sharing the tunable scan settings. Incomplete-handshake matching considers each attempt over a 10-second response window and uses available sequence/acknowledgment evidence. Missing, late, or lost packets and filtered captures can explain incomplete exchanges. SNI exposes only visible requested names; encrypted ClientHello and absent exports limit visibility. SYN counts do not identify Nmap or establish DoS/DDoS. The cleartext copied filter is a broad protocol inspection aid and includes protocol-upgrade exchanges; review TLS context. ARP duplicate and zero-window checks require explicit Wireshark annotations in the enriched export.

The sample now includes a synthetic TLS ClientHello, DNS response flags, ARP duplicate annotation, zero-window annotation, and HTTP response metadata. No live reputation feeds or external hostname resolution are used.

Field references: [TLS SNI](https://www.wireshark.org/docs/dfref/t/tls.html), [TCP](https://www.wireshark.org/docs/dfref/t/tcp.html), [DNS](https://www.wireshark.org/docs/dfref/d/dns.html), [ARP](https://www.wireshark.org/docs/dfref/a/arp.html). `recipes.js` owns the shared catalog and evaluators; include it in every static deployment.
