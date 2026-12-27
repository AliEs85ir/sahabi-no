# Network capture experiments

## Purpose and collection method

This dataset records upload and download traffic for the Bale and Eitaa messaging apps. Each app has four scenarios: upload and download of a 1 MB or 10 MB test file, where MB means 1,000,000 bytes. Each scenario was captured three times, for 24 PCAP files in total.

All 24 runs used the same collection method. The apps were not force stopped. Automatic media downloads were disabled, and capture began only after synchronization had finished. PCAPdroid used a filter dedicated to the app under test. Recording stopped after the transfer completed and approximately five additional seconds had elapsed. The captures therefore include some protocol and app activity around the transfer; they are not isolated payload files.

## Layout and names

The relative path is `data/pcap/<application>/<scenario>/run_<repeat>.pcap`. Application is `Bale` or `Eitaa`; scenario is `upload_1mb`, `upload_10mb`, `download_1mb`, or `download_10mb`; repeat is `01`, `02`, or `03`. This is the three-level layout scanned by `CaptureScanner`. The project seed data enables network analysis for both application titles. The scanner accepts `.pcap` files in this layout, but does not itself enforce the scenario or run-name convention.

## Initial validation

The inventory contains all 24 expected paths, with no missing or extra capture and no identical SHA-256 digest. Every file has a readable PCAP header and packet records. All use RAW IP data link type 101 and contain IPv4 traffic; no IPv6, malformed, or capture-truncated packets were found in this initial pass. The dominant payload direction and approximate volume match the named scenario in every run. No run currently requires recapture on this evidence alone. Full per-file hashes and initial measurements are in [pcap-manifest.csv](pcap-manifest.csv).

Eitaa uploads use substantially more TCP connections than Bale uploads. Eitaa uploads also contain more received payload alongside the upload, and some Eitaa downloads distribute received payload across multiple flows. RST and zero receive-window packets occur in some captures. These observations do not, on their own, establish transfer failure, significant unrelated traffic, or cache use.

## Measurement limits

The manifest records preliminary capture checks, not the Java analyzer's final metrics. Payload totals sum observed TCP and UDP payload bytes by direction and may include retransmitted bytes and app traffic outside the test transfer. They are not unique file bytes or verified application throughput. SYN/SYN-ACK pair counts are preliminary packet-level matches; they are not a final connection count or RTT metric. Duration spans the first and last captured packet, including the post-transfer wait, and is not transfer time. The direction uses the capture's identified local endpoint; the manifest does not publish addresses. Structural validity does not prove that the entire application transfer was captured. A database query was not used to verify current application activation; the application match is based on the project's seed and migration definitions.

Raw `.pcap`, `.pcapng`, and `.bin` files are excluded from Git. The manifest contains metadata only.

## Java analyzer measurements

`services/pcap_analyzer` streams classic PCAP records. Transferred bytes sum captured record lengths, including captured link headers. Payload bytes sum observed TCP and UDP payload in both directions, including retransmissions. Overhead is `(transferred - payload) / transferred`; it is unavailable for an empty capture. The analyzer counts TCP sequence range overlaps as retransmissions (an estimate, not confirmed packet loss), qualifying zero receive-window announcements, and TCP packets with RST. It assigns server ports only where SYN or valid SYN-ACK establishes the responder and chooses the unique port with the most observed TCP payload. Unmeasurable RTT and tied or unknown ports remain absent.

Handshake RTT uses the first SYN to the first matching SYN-ACK, in capture timestamp seconds. A retransmitted SYN therefore contributes its delay and the result need not be pure network RTT. `analysis.handshake-rtt-policy: EXCLUDE_RETRANSMITTED` omits those handshakes; the default is `FIRST_SYN`. The default `analysis.invalid-packet-policy: FAIL_CAPTURE` rejects malformed, truncated or fragmented packets. `SKIP_PACKET` continues diagnosis and reports the skipped count as an incomplete-analysis error; it never stores partial metrics. Set these in `analyzer.yaml` or override with `HANDSHAKE_RTT_POLICY` and `INVALID_PACKET_POLICY`.

The captures can include app background traffic, capture start or stop gaps, encrypted application data and retransmitted bytes. PCAPdroid payload totals cannot establish unique file bytes, application throughput or service failure. Fragment reassembly, TCP Fast Open RTT and PCAPNG are outside this analyzer's scope.

PCAPdroid captures traffic from a VPN/proxy viewpoint. Its TCP handshakes, resets, sequence overlaps and receive-window announcements describe the observed legs at that viewpoint; a proxy or VPN may terminate or transform a connection. These indicators therefore cannot, by themselves, establish the behavior of the remote server or end-to-end packet loss.

For relevant tests with Java 17, run `mvn test` in `services/pcap_analyzer`. The PostgreSQL integration tests use an isolated Testcontainers database and require a running Docker daemon. `mvn -DskipTests package` builds the service jar without running tests.
