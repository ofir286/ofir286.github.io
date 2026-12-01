---
title: "sealighter-rs: an ETW logger in Rust"
date: 2026-12-05
draft: true            # true = not published. Change to false (or delete the line) to publish
tags: ["etw", "rust", "windows"]
series: ["sealighter-rs and ETW internals"]   # same text in every article of a series
summary: "Sealighter rust clone with some additional featres and QoL changes."
description: "ETW research tool with process enrichment, symbol resulation and more"
showToc: true          # table of contents on the right/top
---
## Sealighter-rs

### intro
I've been a big fan of [Sealighter](https://github.com/pathtofile/Sealighter) for a long time now. i have found it a very convenient and research oriented tool to do exactly what i need when researching and testing ETW
ive created this version to try and do the exact same thing, mostly for myself, and in time added more and more features i was missing for my research.
it had gotten to a point where i think it might be actually useful to use by other people so I decided to publish it.

it is meant to work out of the box with original sealighter configs with a few caveats ([the differences are listed in the README](https://github.com/ofir286/sealighter-rs#differences-from-the-original-sealighter)), and adds more options on top of them that ill go into their detail in this article, the notable ones are:

- process name and commandline enrichment
- tapping into existing sessions
- symbol resolution (including remote processes and the kernel, resolved from PDBs downloaded from the Microsoft symbol server)
- rundown events (events showing the current state of when the ETW session had started - see the [dedicated article](/posts/rundown-events/) about this)
- threat intelligence provider support - using the awesome work from [Connor McGarr's research on the SecurityTrace flag](https://connormcgarr.github.io/securitytrace-etw-ppl/)
- kernel provider stack traces
- some other weird options no one will probably use

if you are not familiar with Sealighter it is a research tool for ETW research allowing the researcher to subscribe and filter to multiple ETW providers in a very robust way. all this work is built on top of what @pathotfile has already built so all credit goes to him - https://github.com/pathtofile/Sealighter

this project is using ferrisetw ([my branch of it](https://github.com/ofir286/ferrisetw/tree/sealighter-rs)) to handle the subscription, session creation and event parsing of ETW, which is a rust project inspired by krabsetw, which is what the original sealighter uses.

to give you a taste before the details: with one extra line in the config, a bare process creation event also tells you what the new process is and how it was started (the full config and event are in the Quick Start below):

```json
"enriched_process_command_line_ProcessID": "\"C:\\Windows\\system32\\cmd.exe\" /c whoami"
```

### Quick Start
to start using the tool you need a config file that specifies the ETW sessions you want to create and the providers you want to subscribe to, once your config file is set you can run the tool and start getting events.

example ([example_config.json](https://github.com/ofir286/sealighter-rs/blob/main/example_config.json)):
```json
{
    "session_properties": {
        "session_name": "Sealighter-Trace",
        "output_format": "stdout"
    },
    "user_traces": [
        {
            "trace_name": "ProcessCreation",
            "provider_name": "Microsoft-Windows-Kernel-Process",
            "keywords_any": 16,
            "filters": {
                "any_of": {
                    "event_id_is": [ 1 ]
                }
            },
            "enrich_process_command_line_fields": [ "ProcessID" ]
        }
    ]
}
```
after running it we will start getting events:
```json
{
  "header": {
    "activity_id": "{00000000-0000-0000-0000-000000000000}",
    "event_flags": 576,
    "event_id": 1,
    "event_name": "",
    "event_opcode": 1,
    "event_version": 3,
    "process_id": 6792,
    "provider_guid": "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",
    "provider_name": "Microsoft-Windows-Kernel-Process",
    "task_name": "ProcessStart",
    "thread_id": 3720,
    "timestamp": "2026-12-01T05:14:01.3809254Z",
    "trace_name": "ProcessCreation"
  },
  "properties": {
    "CreateTime": "2026-12-01 05:14:01.3808434 +00:00:00",
    "Flags": 0,
    "ImageChecksum": 94875,
    "ImageName": "\\Device\\HarddiskVolume3\\Windows\\System32\\whoami.exe",
    "MandatoryLabel": "S-1-16-12288",
    "PackageFullName": "",
    "PackageRelativeAppId": "",
    "ParentProcessID": "0x1A88",
    "ParentProcessSequenceNumber": 35558,
    "ProcessID": "0x654",
    "ProcessSequenceNumber": 35559,
    "ProcessTokenElevationType": 1,
    "ProcessTokenIsElevated": 1,
    "SessionID": "0x0",
    "TimeDateStamp": 2786768421,
    "enriched_process_command_line_ProcessID": "whoami"
  }
}
```

a note on the command line: it is exactly what the parent passed when it created the process, so `whoami` shows up as it was typed in the `cmd /c whoami` line, while a process started with a full path shows that full path.

ill not go over all the config options here, I'll try to go over everything that is actually interesting imo, and is not in the original sealighter

### Process name and Commandline enrichment
a very straightforward addition, but greatly helpful when trying to do some quick checks for events from specific processes. a lot of ETW events contain PID of a process, but in first glance it hard to identify what is this process and do i care about it atm. i found myself constantly running stuff like tasklist| findstr <pid> when researching, and it way worst when i want to go back to logging from a few days ago when this processes no longer exists.
Enter `"enrich_process_name": true` and `"enrich_process_command_line": true,` this 2 flags in your config will automatically enrich the process name and the command line from the PID found in the header of the event.
you can also use `"enrich_process_name_fields":[]` and `"enrich_process_command_line_fields":[]` to specify other fields in the event that the tool will try to enrich upon, so for example we can use a config like this([example_config_enrich_process.json](https://github.com/ofir286/sealighter-rs/blob/main/example_config_enrich_process.json)):
```json
{
    "session_properties": {
        "session_name": "Sealighter-Trace",
        "output_format": "stdout"
    },
    "user_traces": [
        {
            "trace_name": "ProcessCreationEnriched",
            "provider_name": "Microsoft-Windows-Kernel-Process",
            "keywords_any": 16,
            "filters": {
                "any_of": {
                    "event_id_is": [ 1 ]
                }
            },
            "enrich_process_name": true,
            "enrich_process_command_line": true,
            "enrich_process_name_fields": [ "ProcessID", "ParentProcessID" ],
            "enrich_process_command_line_fields": [ "ProcessID", "ParentProcessID" ]
        }
    ]
}
```

to get an event like this:
```json
{
  "header": {
    "activity_id": "{00000000-0000-0000-0000-000000000000}",
    "enriched_process_command_line": "\"C:\\Windows\\system32\\cmd.exe\" /c whoami",
    "enriched_process_name": "C:\\Windows\\System32\\cmd.exe",
    "event_flags": 576,
    "event_id": 1,
    "event_name": "",
    "event_opcode": 1,
    "event_version": 3,
    "process_id": 392,
    "provider_guid": "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",
    "provider_name": "Microsoft-Windows-Kernel-Process",
    "task_name": "ProcessStart",
    "thread_id": 5404,
    "timestamp": "2026-12-01T03:39:01.5549361Z",
    "trace_name": "ProcessCreationEnriched"
  },
  "properties": {
    "CreateTime": "2026-12-01 03:39:01.5548581 +00:00:00",
    "Flags": 0,
    "ImageChecksum": 94875,
    "ImageName": "\\Device\\HarddiskVolume3\\Windows\\System32\\whoami.exe",
    "MandatoryLabel": "S-1-16-12288",
    "PackageFullName": "",
    "PackageRelativeAppId": "",
    "ParentProcessID": "0x188",
    "ParentProcessSequenceNumber": 34925,
    "ProcessID": "0x1408",
    "ProcessSequenceNumber": 34927,
    "ProcessTokenElevationType": 1,
    "ProcessTokenIsElevated": 1,
    "SessionID": "0x1",
    "TimeDateStamp": 2786768421,
    "enriched_process_command_line_ParentProcessID": "\"C:\\Windows\\system32\\cmd.exe\" /c whoami",
    "enriched_process_command_line_ProcessID": "whoami",
    "enriched_process_name_ParentProcessID": "C:\\Windows\\System32\\cmd.exe",
    "enriched_process_name_ProcessID": "C:\\Windows\\System32\\whoami.exe"
  }
}
```

to do this we use a background sessions that subscribes to process creation events both from the kernel session and user session to get both commandline and full image path, and keeps a cache of process by their pid to enrich on each event it is found in.
It also uses process rundown events to populate the cache on startup so it will be full with all alive processes when the session starts (I wrote a [separate article about rundown events](/posts/rundown-events/) if you are interested).
I know its the process image path and not the name, but it give more context and its nicer if you want to filter by its path.
speaking of which i will not go over all the filtering options for this tool since I think the original sealighter did a great job with it, so i tried to match everything from there.
we can now also use this enriched fields for filtering like so:

```json
{
  "session_properties": {
    "session_name": "Sealighter-Trace",
    "output_format": "stdout"
  },
  "user_traces": [
    {
      "trace_name": "ProcessCmdFilter",
      "provider_name": "Microsoft-Windows-Kernel-Process",
      "keywords_any": 16,
      "filters": {
        "all_of": {
          "event_id_is": 1,
          "command_line_contains": "-enc",
          "process_command_line_pid_property": "ProcessID"
        },
        "any_of": {
          "command_line_contains": "powershell",
          "process_command_line_pid_property": "ProcessID"
        }
      },
      "enrich_process_command_line_fields": [ "ProcessID" ]
    }
  ]
}

```

### tapping into existing sessions
this is also pretty straightforward one, an ETW consumer can tap into already existing sessions, so sealighter-rs allows us to do that using the config field: `"tap_session": <session name>`
one of the most important sessions security researchers usually want to look into is the `Microsoft-Windows-Security-Auditing` provider, but you cannot create a new ETW session that will subscribe to this provider if the session is not an autologger session. lucky for us we can just tap into the `Eventlog-Security` session that the eventlog uses. this way we can get the events without creating a new autologger session.

config:
```json
{
    "session_properties": {
        "session_name": "Sealighter-Trace",
        "output_format": "stdout"
    },
    "user_traces": [
        {
            "trace_name": "SecurityAuditing",
            "provider_name": "Microsoft-Windows-Security-Auditing",
            "tap_session": "EventLog-Security"
        }
    ]
}

```

event:
```json
{
  "header": {
    "activity_id": "{AAFF32A9-808B-0000-8D33-FFAA8B80DD01}",
    "event_flags": 576,
    "event_id": 4624,
    "event_name": "",
    "event_opcode": 0,
    "event_version": 2,
    "process_id": 692,
    "provider_guid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
    "provider_name": "Microsoft-Windows-Security-Auditing",
    "task_name": "Logon ",
    "thread_id": 4392,
    "timestamp": "2026-12-01T03:44:40.7600097Z",
    "trace_name": "SecurityAuditing"
  },
  "properties": {
    "AuthenticationPackageName": "Negotiate",
    "ElevatedToken": "%%1843",
    "ImpersonationLevel": "%%1833",
    "IpAddress": "::1",
    "IpPort": "0",
    "KeyLength": 0,
    "LmPackageName": "-",
    "LogonGuid": "00000000-0000-0000-0000-000000000000",
    "LogonProcessName": "seclogo",
    "LogonType": 2,
    "ProcessId": "0x1580",
    "ProcessName": "C:\\Windows\\System32\\svchost.exe",
    "RestrictedAdminMode": "-",
    "SubjectDomainName": "HYRULE",
    "SubjectLogonId": 515958,
    "SubjectUserName": "Administrator",
    "SubjectUserSid": "S-1-5-21-1522251264-1893590724-1340353870-500",
    "TargetDomainName": "HYRULE",
    "TargetLinkedLogonId": 32764251,
    "TargetLogonId": 32764269,
    "TargetOutboundDomainName": "-",
    "TargetOutboundUserName": "-",
    "TargetUserName": "zelda",
    "TargetUserSid": "S-1-5-21-1522251264-1893590724-1340353870-1104",
    "TransmittedServices": "-",
    "VirtualAccount": "%%1843",
    "WorkstationName": "DC-01"
  }
}
```

### Threat intelligence provider
once i saw the awesome research by [Connor McGarr](https://connormcgarr.github.io/securitytrace-etw-ppl/) (see also his [ThreatIntelligenceConsumer](https://github.com/connormcgarr/ThreatIntelligenceConsumer)) which shows how we can create an autologger session that listens to the Threat Intelligence provider and to subscribe to it using a simple user mode hook i had to implement support for this in this tool. when you use in the config `"security_trace_bypass": true` it will perform the hook need to tap into the session.
you still need to follow the usual steps like running the reg file and restart. i've also added my version of the reg file which just makes the session report stack traces as well, it is in the repo.

config:
```json
{
    "session_properties":
    {
        "session_name": "Sealighter-Trace",
        "output_format": "stdout"
    },
    "user_traces":
    [
        {
            "trace_name": "ThreatIntelTrace",
            "provider_name": "Microsoft-Windows-Threat-Intelligence",
            "tap_session": "0MyThreatIntelTrace",
            "security_trace_bypass": true,
            "enrich_process_name": true
        }
    ]
}
```

event:
```json
{
  "header": {
    "activity_id": "{00000000-0000-0000-0000-000000000000}",
    "enriched_process_name": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26100.4-0\\MsMpEng.exe",
    "event_flags": 577,
    "event_id": 7,
    "event_name": "",
    "event_opcode": 0,
    "event_version": 1,
    "process_id": 2980,
    "provider_guid": "{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}",
    "provider_name": "Microsoft-Windows-Threat-Intelligence",
    "task_name": "KERNEL_THREATINT_TASK_PROTECTVM",
    "thread_id": 2464,
    "timestamp": "2026-11-30T10:33:02.0549283Z",
    "trace_name": "ThreatIntelTrace"
  },
  "properties": {
    "BaseAddress": 1895868334080,
    "CallingProcessCreateTime": "2026-11-30 05:29:04.0372786 +00:00:00",
    "CallingProcessId": 2980,
    "CallingProcessProtection": 49,
    "CallingProcessSectionSignatureLevel": 8,
    "CallingProcessSignatureLevel": 55,
    "CallingProcessStartKey": 11540474045136968,
    "CallingThreadCreateTime": "2026-11-30 10:32:40.6339824 +00:00:00",
    "CallingThreadId": 2464,
    "LastProtectionMask": 4,
    "OriginalProcessCreateTime": "2026-11-30 05:29:04.0372786 +00:00:00",
    "OriginalProcessId": 2980,
    "OriginalProcessProtection": 49,
    "OriginalProcessSectionSignatureLevel": 8,
    "OriginalProcessSignatureLevel": 55,
    "OriginalProcessStartKey": 11540474045136968,
    "ProtectionMask": 32,
    "RegionSize": 4096,
    "TargetProcessCreateTime": "2026-11-30 05:29:04.0372786 +00:00:00",
    "TargetProcessId": 2980,
    "TargetProcessProtection": 49,
    "TargetProcessSectionSignatureLevel": 8,
    "TargetProcessSignatureLevel": 55,
    "TargetProcessStartKey": 11540474045136968
  }
}
```

### Symbol resolution
This is the one feature that started this project, I actually implemented this for myself in the original Sealighter a couple of years back.
in a lot of ETW events we can get memory addresses, can be from fields like StartAddress on a thread creation event, or the call stack address we can get for each event using 'report_stacktrace' in the config.
we can use 'resolve_symbols' in the config to automatically try and resolve the symbols of the addresses, by default resolving the stack frames if they are available.
if you want to try and resolve other fields just add to the config `"symbol_resolve_fields"` array with the relevant field names.
by default it uses dbghelp to try and resolve the symbols, from the context of sealighter process - that means it will only be relevant for knowndll addresses that share the same addresses accross process and for kernel addresses.
I know this is not correct per say, but since most of the time what i care about are addresses from ntdll and the like i found it quite helpful without the need of opening a handle to a remote process and downloading its symbols.
mainly because we can get many events from many different processes and fetching symbols to each one in real time sounded a bit too much for me. (there is a remote symbol resolution section just a few lines down don't panic)

config:
```json
{
    "session_properties": {
        "session_name": "Sealighter-Trace",
        "output_format": "stdout"
    },
    "user_traces": [
        {
            "trace_name": "ThreadStartSymbols",
            "provider_name": "Microsoft-Windows-Kernel-Process",
            "keywords_any": 32,
            "filters": {
                "any_of": {
                    "event_id_is": [ 3 ]
                }
            },
            
            "resolve_symbols": true,
            "symbol_resolve_fields": [ "StartAddr", "Win32StartAddr" ],

            "report_stacktrace": true,
            "enrich_process_name": true,
            "enrich_process_command_line": true,
            "enrich_process_name_fields": [ "ProcessID"],
            "enrich_process_command_line_fields": [ "ProcessID"]
        }
    ]
}

```

event:
```json
{
  "header": {
    "activity_id": "{00000000-0000-0000-0000-000000000000}",
    "enriched_process_command_line": "SimpleDllInjection.exe  MsgBoxDLL.dll 6524",
    "enriched_process_name": "C:\\Users\\Administrator\\Desktop\\SimpleDllInjection.exe",
    "event_flags": 577,
    "event_id": 3,
    "event_name": "",
    "event_opcode": 1,
    "event_version": 1,
    "process_id": 4264,
    "provider_guid": "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",
    "provider_name": "Microsoft-Windows-Kernel-Process",
    "task_name": "ThreadStart",
    "thread_id": 6756,
    "timestamp": "2026-12-01T03:55:48.5885733Z",
    "trace_name": "ThreadStartSymbols"
  },
  "properties": {
    "ProcessID": "0x197C",
    "StackBase": 18446672664469237760,
    "StackLimit": 18446672664469213184,
    "StartAddr": "0x7FFF41730660 -> LoadLibraryA+0x0",
    "SubProcessTag": 0,
    "TebBase": 42634096640,
    "ThreadID": "0x3A8",
    "UserStackBase": 42632019968,
    "UserStackLimit": 42632015872,
    "Win32StartAddr": "0x7FFF41730660 -> LoadLibraryA+0x0",
    "enriched_process_command_line_ProcessID": "\"C:\\Windows\\system32\\comp.exe\" ",
    "enriched_process_name_ProcessID": "C:\\Windows\\System32\\comp.exe"
  },
  "stack_trace": [
    "0xFFFFF80446AD56E8 -> EtwWrite+0x28",
    "0xFFFFF80446E9D354 -> MmUnmapViewInSystemSpace+0x6B4",
    "0xFFFFF80446E9CD77 -> MmUnmapViewInSystemSpace+0xD7",
    "0xFFFFF80446EA7564 -> RtlFreeUnicodeString+0x24D4",
    "0xFFFFF80446EA6C8F -> RtlFreeUnicodeString+0x1BFF",
    "0xFFFFF80446EA67B1 -> RtlFreeUnicodeString+0x1721",
    "0xFFFFF80446C451E5 -> setjmpex+0x8BD5",
    "0x7FFF42AC12B4 -> NtCreateThreadEx+0x14",
    "0x7FFF403BE2BF -> CreateRemoteThreadEx+0x29F",
    "0x7FFF41749D38 -> CreateRemoteThread+0x38",
    "0x7FF707FC1206",
    "0x7FF707FC1780",
    "0x7FFF41724CC0 -> BaseThreadInitThunk+0x10",
    "0x7FFF42A9EDBB -> RtlUserThreadStart+0x2B"
  ]
}
```

### remote symbol resolution
we do support the option to specify in the session properties a specific remote process we would like to use for resolving the symbols from the events, so, to use a common example we can target lsass to see what specific addresses and the symbols of this addresses mimikatz and other credential dumping tools are reading from it.
to get symbols from a remote process in this way we actually do not open a handle to it and we do not use dbghelp (not directly at least).
we use another tool i wrote called [symbol_finder](https://github.com/ofir286/symbol_finder) which can take a file and download and parse its pdb from microsoft symbol server
we combine it with a rundown ETW events and live ETW events of module_load events to get all modules loaded into the target process, their image paths and base addresses in the process.
then for each one we use symbol_finder to download and parse the pdbs, than when we get an event with an address, we see what is the module whose address space this address is in (from the cache we built) we can then subtract this address so we are left with the RVA of the address and the module. we then use symbol finder on this module with the RVA to find the correct symbol.
we do all of that because A i thought it was cool to combine what i learned about ETW rundown events and another tool that i have made, and B since i wanted to be able to parse symbols also in protected processes where opening a direct handle to them is not easy.
note about this example event, depending on the OS version you are using you might need to enable this type of event on the specific process you want to see it on using a PPL process.

config:
```json
{
  "session_properties": {
    "session_name": "Sealighter-Trace",
    "output_format": "file",
    "output_filename": "sealighter_output_remote_symbols.jsonl",
    "symbol_resolve_process": "lsass.exe",
    "symbol_cache_dir": "cache"
  },
  "user_traces": [
    {
      "trace_name": "ThreatIntelTrace",
      "provider_name": "Microsoft-Windows-Threat-Intelligence",
      "tap_session": "0MyThreatIntelTrace",
      "security_trace_bypass": true,
      "enrich_process_name": true,
      "enrich_process_name_fields": [
        "CallingProcessId",
        "TargetProcessId"
      ],
      "resolve_symbols": true,
      "symbol_resolve_fields": [ "BaseAddress", "Address" ],
      "filters": {
        "all_of": {
          "process_name_contains": ["lsass.exe"],
          "process_name_pid_property": "TargetProcessId",
          "event_id_is": 13
        }
      }
    }
  ]
}

```

event:
```json
{
    "header":
    {
        "activity_id": "{00000000-0000-0000-0000-000000000000}",
        "enriched_process_name": "C:\\Users\\Administrator\\Desktop\\mimikatz.exe",
        "event_flags": 577,
        "event_id": 13,
        "event_name": "",
        "event_opcode": 0,
        "event_version": 1,
        "process_id": 6384,
        "provider_guid": "{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}",
        "provider_name": "Microsoft-Windows-Threat-Intelligence",
        "task_name": "KERNEL_THREATINT_TASK_READVM",
        "thread_id": 6804,
        "timestamp": "2026-12-01T05:09:52.0983003Z",
        "trace_name": "ThreatIntelTrace"
    },
    "properties":
    {
        "BaseAddress": "0x7FFF3F39DC88 -> msv1_0!SspCredentialList",
        "BytesCopied": 16,
        "CallingProcessCreateTime": "2026-12-01 05:09:12.2589482 +00:00:00",
        "CallingProcessId": 6384,
        "CallingProcessProtection": 0,
        "CallingProcessSectionSignatureLevel": 0,
        "CallingProcessSignatureLevel": 0,
        "CallingProcessStartKey": 11540474045172420,
        "CallingThreadCreateTime": "2026-12-01 05:09:12.2589505 +00:00:00",
        "CallingThreadId": 6804,
        "OperationStatus": 0,
        "TargetProcessCreateTime": "2026-11-30 05:28:51.5656042 +00:00:00",
        "TargetProcessId": 692,
        "TargetProcessProtection": 0,
        "TargetProcessSectionSignatureLevel": 0,
        "TargetProcessSignatureLevel": 12,
        "TargetProcessStartKey": 11540474045136908,
        "enriched_process_name_CallingProcessId": "C:\\Users\\Administrator\\Desktop\\mimikatz.exe",
        "enriched_process_name_TargetProcessId": "C:\\Windows\\System32\\lsass.exe"
    }
}
```


### kernel provider stack trace
not much to say here other than its kinda works, but take this with a grain of salt since the kernel trace behaves differently than normal user sessions, and the kernel stacks arrive seperatly from the event itself we than need to patch together using QPC timestamps, its cool but dont rely on its accuracy.
to use it you also need to specify the opcode you want to see its stack trace as follows:

config:
```json
{
  "session_properties": {
    "session_name": "Sealighter-Trace",
    "output_format": "stdout",
    "symbol_resolve_process": "comp.exe",
    "symbol_cache_dir": "cache"
  },
  "kernel_traces": [
    {
      "trace_name": "VirtualAllocStack",
      "provider_name": "virtual_alloc",
      "report_stacktrace": true,
      "report_stacktrace_opcodes": [98],
      "resolve_symbols": true,
      "enrich_process_name": true,
      "filters": {
        "all_of": {
          "opcode_is": 98
        }
      }
    }
  ]
}

```

event:
```json
{
  "header": {
    "activity_id": "{00000000-0000-0000-0000-000000000000}",
    "enriched_process_name": "C:\\Windows\\System32\\comp.exe",
    "event_flags": 832,
    "event_id": 0,
    "event_name": "",
    "event_opcode": 98,
    "event_version": 2,
    "process_id": 6564,
    "provider_guid": "{3D6FA8D3-FE05-11D0-9DDA-00C04FD7BA7C}",
    "provider_name": "MSNT_SystemTrace",
    "task_name": "PageFault",
    "thread_id": 2616,
    "timestamp": "2026-12-01T05:32:29.656602Z",
    "trace_name": "VirtualAllocStack"
  },
  "properties": {
    "BaseAddress": 734565740544,
    "Flags": 4096,
    "ProcessId": "0x19A4",
    "RegionSize": null
  },
  "stack_trace": [
    "0xFFFFF804470798F1 -> ntoskrnl!ExpSnapShotHandleTables+0x1132d",
    "0xFFFFF80446F3E81B -> ntoskrnl!NtAllocateVirtualMemory+0x1ab",
    "0xFFFFF80446C451E5 -> ntoskrnl!KiSystemServiceCopyEnd+0x25",
    "0xFFFFF80446C35B40 -> ntoskrnl!KiServiceLinkage",
    "0xFFFFF80446F6E96D -> ntoskrnl!MiCheckForUserStackOverflow+0x1a1",
    "0xFFFFF80446A9F88D -> ntoskrnl!MiUserFault+0x7ad",
    "0xFFFFF80446A9ECCB -> ntoskrnl!MmAccessFault+0x13b",
    "0xFFFFF80446C41056 -> ntoskrnl!KiPageFault+0x356",
    "0x7FFF42A6A8D4 -> ntdll!LdrpResSearchResourceMappedFile+0xf8",
    "0x7FFF42A6A673 -> ntdll!LdrResSearchResource+0x5b3",
    "0x7FFF42A6A0A9 -> ntdll!LdrResFindResourceDirectory+0x79",
    "0x7FFF41727324 -> kernel32!BasepProbeForDllManifest+0xb4",
    "0x7FFF42A95968 -> ntdll!LdrpFindDllActivationContext+0x6c",
    "0x7FFF42A4275B -> ntdll!LdrpMapAndSnapDependency+0x4f",
    "0x7FFF42A537E4 -> ntdll!LdrpMapDllWithSectionHandle+0x260",
    "0x7FFF42A5C280 -> ntdll!LdrpMapDllNtFileName+0x194",
    "0x7FFF42A5B798 -> ntdll!LdrpMapDllFullPath+0xe0",
    "0x7FFF42A5B517 -> ntdll!LdrpProcessWork+0x77",
    "0x7FFF42A46E28 -> ntdll!LdrpLoadDllInternal+0x260",
    "0x7FFF42A54E18 -> ntdll!LdrpLoadDll+0xb0",
    "0x7FFF42A547E6 -> ntdll!LdrLoadDll+0x106",
    "0x7FFF403B3DE2 -> KernelBase!LoadLibraryExW+0x172",
    "0x7FFF403BC891 -> KernelBase!LoadLibraryExA+0x31",
    "0x7FFF403FD68F -> KernelBase!LoadLibraryA+0x3f",
    "0x7FFF41724CC0 -> kernel32!BaseThreadInitThunk+0x10",
    "0x7FFF42A9EDBB -> ntdll!RtlUserThreadStart+0x2b"
  ]
}
```
* note used remote symbols here to get a more accurate view of the symbols.