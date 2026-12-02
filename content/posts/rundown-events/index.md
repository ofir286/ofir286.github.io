---
title: "ETW Rundown Events"
date: 2026-12-02
draft: true            # true = not published. Change to false (or delete the line) to publish
tags: ["etw", "rust", "windows"]
series: ["sealighter-rs and ETW internals"]   # same text in every article of a series
summary: "What are ETW Rundown events, and how to use them"
description: "ETW Rundown events - getting events that describe the current state instead of the usual realtime nature of ETW"
showToc: true          # table of contents on the right/top
---
## ETW Rundown Events

### Intro
I first encountered rundown events in an MSDN doc by mistake ([the image load page](https://learn.microsoft.com/en-us/windows/win32/etw/image#:~:text=EVENT_TRACE_TYPE_DC_START)). At first it sounded wrong, after all I've been using ETW for a long time and never saw this kind of behaviour.

So I decided to investigate, and the results are this article and the implementation in [sealighter-rs](https://github.com/ofir286/sealighter-rs).

### What are Rundown Events
ETW rundown events are snapshot events emitted by ETW providers to capture the current state of already-running processes, loaded modules, threads, or JIT-compiled methods when tracing starts or stops mid-session.

This means that we can get a glimpse of what happened on the machine before our trace had started.
Specifically, process events and image load events were the first to interest me.

In all of my past research projects, if I wanted to listen to process creation events to create some kind of cache to enrich later events, it had to come with manual snapshotting of the currently running processes to make sure all the available processes are in my cache.

If I can use ETW to just ask it nicely to also give all the current running processes, and in the same session so with the same handling, well, this speaks directly to the lazy part of my research persona.

### Subscribing to rundown events from user traces
Looking at [EtwExplorer](https://github.com/zodiacon/EtwExplorer) (by Pavel Yosifovich) on the `Microsoft-Windows-Kernel-Process` provider, I could see event 15 - ProcessRundown:

![EtwExplorer showing the ProcessRundown event](etw-explorer-processrundown.png)

But when trying to start a session and filtering on event ID 15, I saw no events.

Like in the days of old (this was 2 years ago), I turned to Google and found, like always, a Stack Overflow post with exactly 1 answer, which was exactly what I needed ([link](https://stackoverflow.com/questions/73494012/how-to-get-rundown-events-with-circular-buffer-tracing-with-etw#:~:text=I%20found%20that%20the%20following%20code%20works%3A)).

To actually receive rundown events we need to call `EnableTraceEx2` with `EVENT_CONTROL_CODE_CAPTURE_STATE` as the ControlCode.

I have implemented this into sealighter-rs as part of the config (`"capture_state": true`), so I could use it comfortably with other sessions and filters.

Config ([example_config_capture_state.json](https://github.com/ofir286/sealighter-rs/blob/main/advanced/example_config_capture_state.json)):
```json
{
    "session_properties": {
        "session_name": "Sealighter-Trace",
        "output_format": "stdout"
    },
    "user_traces": [
        {
            "trace_name": "ProcessRundown",
            "provider_name": "Microsoft-Windows-Kernel-Process",
            "keywords_any": 16,
            "capture_state": true
        }
    ]
}
```

Event example:
```json
{
  "header": {
    "activity_id": "{00000000-0000-0000-0000-000000000000}",
    "event_flags": 576,
    "event_id": 15,
    "event_name": "",
    "event_opcode": 0,
    "event_version": 1,
    "process_id": 4756,
    "provider_guid": "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",
    "provider_name": "Microsoft-Windows-Kernel-Process",
    "task_name": "ProcessRundown",
    "thread_id": 5348,
    "timestamp": "2026-12-02T03:12:05.4024668Z",
    "trace_name": "ProcessRundown"
  },
  "properties": {
    "CreateTime": "2026-11-30 05:28:49.0049495 +00:00:00",
    "Flags": 0,
    "ImageChecksum": 234193,
    "ImageName": "\\Device\\HarddiskVolume3\\Windows\\System32\\smss.exe",
    "MandatoryLabel": "S-1-16-16384",
    "PackageFullName": "",
    "PackageRelativeAppId": "",
    "ParentProcessID": "0x4",
    "ParentProcessSequenceNumber": 1,
    "ProcessID": "0x13C",
    "ProcessSequenceNumber": 3,
    "ProcessTokenElevationType": 1,
    "ProcessTokenIsElevated": 1,
    "SessionID": "0x0",
    "TimeDateStamp": 182390734
  }
}
```

There are also dedicated rundown providers, like `Microsoft-Windows-DotNETRuntimeRundown` and `Microsoft-Windows-Kernel-PnP-Rundown`.

I also found out that Matthew Green ([@mgreen27](https://x.com/mgreen27)) wrote a Velociraptor VQL artifact that uses `Microsoft-Windows-DotNETRuntimeRundown` to hunt suspicious reflected assemblies ([article](https://labs.infoguard.ch/posts/clraptor_hunting_for_assemblies/#capability-1-windowsdetectionreflectedassemblies)).

Unfortunately, other than process creation and the dedicated providers, I was not able to find other modern manifest based providers that report rundown events.

### Subscribing to rundown events from kernel traces
For kernel traces this is way more straightforward. The kernel provider will emit the rundown events if you subscribe to the correct provider and opcode.
Using that we can see rundown events for threads, image loads and more. You can look for DCStart events in [the documentation](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-mof-classes), all DCStart events are rundown events at the start of the session.

Image load example - get all the images that are currently loaded into processes. As we can see in [the docs](https://learn.microsoft.com/en-us/windows/win32/etw/image-load), the opcode for the DCStart event of image_load is `3`.

Config:
```json
{
  "session_properties": {
    "session_name": "Sealighter-Trace",
    "output_format": "stdout"
  },
  "kernel_traces": [
    {
      "trace_name": "ImageLoadRundown",
      "provider_name": "image_load",
      "enrich_process_name": true,
      "enrich_process_name_fields": ["ProcessId"],
      "filters":
      {
      	"all_of":
      	{
      		"opcode_is": 3
      	}
      }
    }
  ]
}
```

Event:
```json
{
  "header": {
    "activity_id": "{00000000-0000-0000-0000-000000000000}",
    "event_flags": 848,
    "event_id": 0,
    "event_name": "",
    "event_opcode": 3,
    "event_version": 3,
    "process_id": 4294967295,
    "provider_guid": "{2CB15D1D-5FC1-11D2-ABE1-00A0C911F518}",
    "provider_name": "MSNT_SystemTrace",
    "task_name": "Image",
    "thread_id": 4294967295,
    "timestamp": "2026-12-02T05:18:44.7561095Z",
    "trace_name": "ImageLoadRundown"
  },
  "properties": {
    "DefaultBase": 140734310252544,
    "FileName": "\\Device\\HarddiskVolume3\\Windows\\System32\\msvcrt.dll",
    "ImageBase": 140734310252544,
    "ImageChecksum": 723134,
    "ImageSize": 667648,
    "ProcessId": "0x2B4",
    "Reserved0": 0,
    "Reserved1": 0,
    "Reserved2": 0,
    "Reserved3": 0,
    "Reserved4": 0,
    "SignatureLevel": 12,
    "SignatureType": 1,
    "TimeDateStamp": 0,
    "enriched_process_name_ProcessId": "C:\\Windows\\System32\\lsass.exe"
  }
}
```

### Usage
I find rundown events to be very useful, and there are several features in sealighter-rs itself which heavily rely upon them, like the [process name and command line enrichment](/posts/sealighter-rs-intro/#process-name-and-command-line-enrichment) and [remote symbol resolution](/posts/sealighter-rs-intro/#remote-symbol-resolution).

Specifically for remote symbol resolution, the image load rundown event is what allows us to find the image base of loaded modules, even for processes we could not enumerate live since we lack the permission to do so (protected processes).

I'm sure there are many other cool use cases out there, and the Velociraptor example from before is just an example of how powerful this type of event can be.

### Wrapping up
Nothing in here is new or novel. Everything is documented clearly in Microsoft docs if you dig in the correct places, and apparently many tools I have been using for a while already use and take advantage of rundown events, like PerfView.
But since it came as a surprise to me, I thought it might be worth writing about.