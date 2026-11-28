# Week 01 Case Analysis: Unidentified ClickFix Pushes NetSupport RAT

- **Capture File:** `2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap`
- **Analysis Date:** 2026-11-28
- **Analyst Focus:** Network Triage & Incident Response

## 1. Executive Summary
Host `10.11.16.128` exhibited traffic consistent with a ClickFix-style lure chain (`crownherliving[.]com`, `wuntred[.]com`, `adsmanagertgo[.]click`, `adsmanagerast[.]pro`) followed by NetSupport RAT command-and-control (C2) beaconing to `93[.]152[.]209[.]36`. A `CMD=POLL` request is observed at `121.64s`, followed by encrypted `CMD=ENCD` traffic at `122s` and recurring 60-second beacons.

## 2. Methodology & Observations
- **Host Triage:** Reviewed `Statistics -> Conversations -> IPv4` in Wireshark and identified `10.11.16.128` as the primary internal initiator.
- **DNS & Media Check:** Filtered DNS queries (`dns`) to trace initial resolution and redirect domains. Inspected `/0909.mp4` from `94[.]26[.]0[.]162` via `Follow -> HTTP Stream` and confirmed an MP4 header (`ftypisom`).
- **C2 Stream Analysis:** Filtered HTTP traffic with `http.request.uri contains "fakeurl.htm"` and inspected headers/payloads, identifying `User-Agent: NetSupport Manager/1.3` and `Server: NetSupport Gateway/1.92`.

## 3. Indicators of Compromise (IOCs)
| Type | Indicator | Context |
| :--- | :--- | :--- |
| Victim IP | `10.11.16.128` | Internal host generating C2 beacons (GW/DNS: `10.11.16.2`) |
| Domain | `crownherliving[.]com`, `wuntred[.]com`, `adsmanagertgo[.]click`, `adsmanagerast[.]pro` | Initial / redirect / ad domains observed in capture |
| IP / URI | `93[.]152[.]209[.]36` (`/fakeurl.htm`) | NetSupport C2 endpoint (`CMD=POLL`, `CMD=ENCD`) |
| IP / URI | `94[.]26[.]0[.]162` (`/0909.mp4`) | External host serving MP4 file |
| User-Agent | `NetSupport Manager/1.3` | C2 HTTP request header |

## 4. Why It Is Suspicious
- Periodic ~60-second HTTP POST beaconing to `/fakeurl.htm` with `CMD=ENCD` parameters rather than normal interactive browsing.
- Use of `NetSupport Manager/1.3` and `NetSupport Gateway/1.92` headers over raw IP HTTP traffic to an external address.

## 5. Recommended IR Actions
- Isolate `10.11.16.128` from the network and collect endpoint artifacts (running processes, parent-child process tree, scheduled tasks/run keys, browser/clipboard history if available).
- Block `93[.]152[.]209[.]36` and associated redirect domains at perimeter firewall/DNS/proxy controls, and hunt across logs for additional hosts contacting the same indicators.
