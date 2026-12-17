---
title: "Eventlog Classic ETW Events"
date: 2026-12-16
draft: false
tags: ["etw", "rust", "windows"]
series: ["sealighter-rs and ETW internals"]
summary: "What are Eventlog Classic ETW events, and how to parse them"
description: "Eventlog Classic ETW events (win:EventlogClassic): why standard ETW tools show event ID 0 and raw binary data for providers like Service Control Manager, and how to parse them in sealighter-rs and ferrisetw."
showToc: true
---
## Eventlog Classic ETW Events

### Intro
When I was looking into ETW service-related events, the `Microsoft-Windows-Services` provider was the first option I used. It is well known, has most of what I needed, and even contains the `ClientProcessId` field on most events, which is crucial when wanting to triage a suspicious process creating, changing, or starting a service.

But this provider was lacking one event I was interested in: service creation. If malware were to create a service as a backdoor and set its start type to automatic, without explicitly starting it, it would run on the next boot, and I would have no indication that it is related to the malware I found.

After digging around a bit, I saw the event I was looking for in a different provider, `Microsoft-Windows-Security-Auditing`, as [event 4697](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697), and version 1 of the event also contains `ClientProcessId`. This provider is not easy to just listen to, though we can do that by [tapping into the existing session](/posts/sealighter-rs-intro/#tapping-into-existing-sessions) used by the Event Log. The only problem was that this event can be turned on and off via the audit settings in Group Policy or by using `auditpol.exe`.

I wanted to find a reliable source for this telemetry that will always report a service creation.

### The problem: subscribing to Service Control Manager
Looking at the Event Log, I saw there is an event in the `System` log that is always logged:

![Event Viewer System log showing event 7045 for a newly created service](system-log-service-created.png)

Looking at the XML of the event, we also see the provider it came from, `Service Control Manager`, with event ID `7045`:

![XML view of Service Control Manager event 7045 in Event Viewer](system-log-service-created-xml.png)

I tried to subscribe to this provider to get this event for myself, but it was not working as I expected. On one hand, I do see it has a manifest, and looking at [EtwExplorer](https://github.com/zodiacon/EtwExplorer) (by Pavel Yosifovich), I can see the events and their respective fields:

![EtwExplorer showing Service Control Manager event 7045 and its template fields](etw-explorer-scm.png)

On the other hand, trying to use known tools gave me weird results. PerfView showed an almost empty event:

![PerfView showing Service Control Manager event as EventID(0) with empty formatted message](perfview-classic-event.png)

And capturing the same provider with `logman` and decoding the `.etl` file with `tracerpt`:

```cmd
logman create trace scm_test -p "Service Control Manager" -o scm_test.etl -ets
:: trigger service creation here
logman stop scm_test -ets
tracerpt scm_test.etl -o scm_test.xml -of XML
```

showed this:

```xml
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Guid="{555908d1-a6d7-4695-8e1e-26931d2012f4}"/>
<EventID>0</EventID>
<Version>0</Version>
<Level>4</Level>
<Task>0</Task>
<Opcode>0</Opcode>
<Keywords>0x8000000000000000</Keywords>
<TimeCreated SystemTime="2026-12-16T01:54:46.243876900-06:00"/>
<Correlation ActivityID="{6cd60296-f81b-4eab-a4ff-71db27247234}"/>
<Execution ProcessID="848" ThreadID="6360" ProcessorID="2" KernelTime="0" UserTime="0"/>
<Channel/>
<Computer/>
</System>
<BinaryEventData>DA7DCBB7328DDD01851B004018005300650072007600690063006500200043006F006E00740072006F006C0020004D0061006E00610067006500720000001C00010500000000000515000000A7C3B423F6EF90E8183F9FEBF4010000050054006500730074005300650072007600690063006500000063003A005C0074006500730074005C006E006F006E00650078006900730074002E006500780065000000750073006500720020006D006F00640065002000730065007200760069006300650000006100750074006F0020007300740061007200740000004C006F00630061006C00530079007300740065006D00000000000000</BinaryEventData>
</Event>
```

We clearly got the event data, but the event ID is `0`, and nothing was parsed correctly.

### What is `win:EventlogClassic`?
Inspecting the provider a bit closer with `logman` showed an interesting keyword set:

```text
C:\Users\link>logman query providers "Service Control Manager"

Provider                                 GUID
-------------------------------------------------------------------------------
Service Control Manager                  {555908D1-A6D7-4695-8E1E-26931D2012F4}

Value               Keyword              Description
-------------------------------------------------------------------------------
0x0080000000000000  win:EventlogClassic  Classic
0x8000000000000000  System               System

PID                 Image
-------------------------------------------------------------------------------
0x000005d4


The command completed successfully
```

`win:EventlogClassic` ([`StandardEventKeywords.EventLogClassic`](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.standardeventkeywords), defined in the Windows SDK's `winmeta.xml` as *"Attached to events raised using classic eventlog API"*). Since I got to this event from the Event Log in the first place, I assumed it was related and started to search for this term. It marks legacy Event Log events raised through the [`ReportEventW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reporteventw) Win32 API that have been bridged into the modern Windows Eventing architecture.

Microsoft documents the legacy on-disk [`EVENTLOGRECORD`](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-eventlogrecord) structure, but does not officially document the binary layout placed inside ETW `UserData` when these events are delivered over ETW. The ETW `UserData` layout is smaller because several fields (like PID, TID, and level) are already in the ETW header. Its fields are serialized sequentially in little-endian byte order:

| Offset | Size | Field | Example from the `7045` hex above |
| --- | --- | --- | --- |
| `0` | 8 bytes | `FILETIME` (time created) | `DA7DCBB7328DDD01` |
| `8` | 2 bytes | `u16` real Event ID | `851B` (`0x1B85` = `7045`) |
| `10` | 2 bytes | `u16` qualifier | `0040` (`0x4000` = `16384`) |
| `12` | 2 bytes | `u16` source name length in WCHARs (including NUL) | `1800` (`24` WCHARs) |
| `14` | variable | UTF-16LE NUL-terminated source name | `"Service Control Manager\0"` |
| next | 2 bytes | `u16` SID length in bytes | `1C00` (`28` bytes) |
| next | variable | Raw SID bytes | `01050000...` |
| next | 2 bytes | `u16` `NumStrings` (replacement string count) | `0500` (`5` strings) |
| next | variable | *N* NUL-terminated UTF-16LE strings | `"TestService"`, `"c:\test\nonexist.exe"`, `"user mode service"`, `"auto start"`, `"LocalSystem"` |
| next | 4 bytes | `u32` trailing binary data length in bytes | `00000000` (`0` bytes) |
| next | variable | Optional raw binary data | *(empty for 7045)* |

So it seems like all we need to do is parse them correctly using this layout instead of trying to parse them like regular manifest-based ETW events.

These events do, however, have a manifest as we saw in EtwExplorer. Once we extract the real event ID and qualifier from `UserData`, we can copy the `EVENT_RECORD`, patch its header `Id` (and `Version`, from the low byte of the qualifier) to match the manifest, and ask TDH (`TdhGetEventInformation`) for the schema. Then we re-encode the extracted replacement strings as a contiguous block of NUL-terminated UTF-16LE strings and feed that synthetic buffer into the regular TDH property parser, which gives us the named fields generically.

One detail that is easy to miss: `mc.exe` packs a classic 32-bit message ID into the manifest's `EventDescriptor` by putting the low 16 bits in `Id` and the low byte of the qualifier (the facility code, bits 16-23) in `Version`. For `Service Control Manager` the qualifier is `0x4000`, so `Version` happens to be `0`, but for providers like `WinRM` (`0x0007`) or `Volsnap` (`0xC006`), querying TDH with `Version = 0` returns `ERROR_NOT_FOUND` unless you pass `qualifier & 0xff`.

### Parsing classic events in sealighter-rs
I've implemented this in [sealighter-rs](https://github.com/ofir286/sealighter-rs). Most of the change was actually in my [ferrisetw fork](https://github.com/ofir286/ferrisetw/blob/sealighter-rs/src/classic.rs), so if you are using the library from this fork, it should work out of the box.

Config:

```json
{
    "session_properties": {
        "session_name": "Sealighter-Trace",
        "output_format": "stdout"
    },
    "user_traces": [
        {
            "trace_name": "ServiceCreation",
            "provider_name": "Service Control Manager",
            "filters": {
                "any_of": {
                    "event_id_is": [ 7045 ]
                }
            }
        }
    ]
}
```

One important caveat: because classic events always arrive with `EventID == 0` in the ETW header, kernel-level event ID filtering (like `EventFilter::ByEventIds` in `ferrisetw`) will not match `7045`. The `"event_id_is": [ 7045 ]` filter above works because `sealighter-rs` applies it in user space after `ferrisetw` extracts the real event ID from `UserData`.

Output event:

```json
{
  "header": {
    "activity_id": "{92B01CF0-22A0-42BA-8396-60F779A0B76B}",
    "classic": {
      "channel": "",
      "event_message": "A service was installed in the system.\r\n\r\nService Name:  %1\r\nService File Name:  %2\r\nService Type:  %3\r\nService Start Type:  %4\r\nService Account:  %5 ",
      "qualifier": 16384,
      "raw_sid": "010500000000000515000000a7c3b423f6ef90e8183f9febf4010000",
      "real_event_id": 7045,
      "sid_string": "S-1-5-21-599049127-3901812726-3953082136-500",
      "source_name": "Service Control Manager",
      "time_created": 134419568183217275
    },
    "event_flags": 576,
    "event_id": 7045,
    "event_name": "",
    "event_opcode": 0,
    "event_version": 0,
    "process_id": 848,
    "provider_guid": "{555908D1-A6D7-4695-8E1E-26931D2012F4}",
    "provider_name": "Service Control Manager",
    "task_name": "",
    "thread_id": 3368,
    "timestamp": "2026-12-17T04:53:38.32238Z",
    "trace_name": "ServiceCreation"
  },
  "properties": {
    "AccountName": "LocalSystem",
    "ImagePath": "c:\\test\\nonexist.exe",
    "ServiceName": "TestService",
    "ServiceType": "user mode service",
    "StartType": "auto start"
  }
}
```

### Mixed providers and other examples
I also found that there are some providers that include both classic events and modern events. In order to check each event specifically, we can use `wevtutil gp` with `/ge:true` on a specific provider that has `win:EventlogClassic` to see which events carry this keyword as well.

In the `ferrisetw` implementation, on each event we try to parse, we check both the provider keyword and that the event ID in the original header is `0`. If it is, we try to parse it as a classic event, so it should work for mixed providers as well.

Some examples of providers that use classic Event Log events are:

| Provider | GUID | Classic / Manifest | Notable `win:EventlogClassic` event IDs |
| --- | --- | --- | --- |
| `Service Control Manager` | `{555908D1-A6D7-4695-8E1E-26931D2012F4}` | 43 / 0 | 7045 (service installed), 7036 (state change), 7040 (start type changed) |
| `Microsoft-Windows-MsiServer` | `{17E92E2A-3D08-413E-BAEB-A79A262BF486}` | 434 / 0 | 1033/1034 (MSI product installed/removed), 1040/1042 (installer transaction start/end) |
| `Microsoft-Windows-DistributedCOM` | `{1B562E86-B7AA-4131-BADC-B6F3A001407E}` | 37 / 0 | 10000/10001 (DCOM server start failure), 10010 (timeout), 10016 (permission error) |
| `User32` | `{B0AA8734-56F7-41CC-B2F4-DE228E98B946}` | 5 / 0 | 1074 (process initiated shutdown/reboot on behalf of user) |
| `Volsnap` | `{CB017CD2-1F37-4E65-82BC-3E91F6A37559}` | 62 / 0 | 25/33/35/36 (Volume Shadow Copy deleted/aborted) |
| `Microsoft-Windows-CertificateServicesClient-CertEnroll` | `{54164045-7C50-4905-963F-E5BC1EEF0CCA}` | 80 / 0 | 13 (cert enrollment failed), 64 (policy loaded), 86/87 (SCEP failed) |
| `Microsoft-Windows-ProcessExitMonitor` | `{FD771D53-8492-4057-8E35-8C02813AF49B}` | 2 / 2 | 3000 (process exited), 3001 (process terminated by another, Silent Process Exit) |
| `Microsoft-Windows-Security-Kerberos` | `{98E6CFCB-EE0A-41E0-A57B-622D4E1B30B1}` | 33 / 33 | 3 (Kerberos error), 4 (`KRB_AP_ERR_MODIFIED`), 7 (PAC signature error) |
| `Microsoft-Windows-WinRM` | `{A7975C8F-AC13-49F1-87DA-5A984A4AB417}` | 44 / 166 | 10148/10149 (WinRM listening/stopped), 10154 (SPN failure) |
| `Microsoft-Windows-Winlogon` | `{DBE9B383-7CF3-4331-91CC-A3CB16A3B538}` | 20 / 103 | 1002 (shell restarted), 4005 (logon process terminated), 6000 (notification subscriber unavailable) |
| `Microsoft-Windows-TerminalServices-RemoteConnectionManager` | `{C76BAA63-AE81-421C-B425-340B4B24157F}` | 28 / 133 | 1012 (failed logon limit), 1036 (RDS session creation failed) |
| `Microsoft-Windows-WMI` | `{1EDEEE53-0AFE-4609-B846-D8C0B2075B1F}` | 31 / 31 | 10 (event filter reactivation error), 4 (MOF recovery error), 21 (invalid query) |

I did not investigate each provider here, but there might be some interesting events hiding in this list.

### Wrapping up
Eventlog Classic ETW events are used by the Event Log as we saw, and their events are even described in manifests, but their ETW binary layout is undocumented and I could not find a tool that parses them correctly, so I thought this may be useful for others as well.

In our specific example of the service creation event, we are still missing a crucial part that we highlighted in the beginning, which is the client process ID. I do have a way to find it (and do much more), and I will write about it as well very soon.
