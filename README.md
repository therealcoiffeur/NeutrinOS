# NeutrinOS

`muon.dylib` is injected into a host process, beacons to a session handler
(over TLS/WSS), and runs queued JXA (JavaScript for Automation).

> Use this software only on systems and data you own or are explicitly
> authorized to test.

## Architecture

```mermaid
flowchart LR
    run(["test.sh<br/>injects muon.dylib"])
    run -.->|"injects"| watcher

    subgraph hostProc["Host process (SafariForWebKitDevelopment)"]
        direction TB
        watcher["muon.dylib<br/>watcher thread"]
        jxa["JXA executor"]
        watcher -->|"3. run command"| jxa
    end

    subgraph handler["NeutrinOS.py handler"]
        direction TB
        sessions[("command queue")]
        results[("results")]
    end

    subgraph operator["Operator"]
        api["HTTP API + console"]
    end

    watcher -->|"1. health check"| handler
    watcher -->|"2. beacon"| sessions
    sessions -.->|"next queued command"| watcher
    jxa -->|"4. post result"| results
    api -->|"queue command"| sessions
    api -->|"read sessions + results"| sessions

    classDef cHost fill:#e8f0fe,stroke:#1a73e8
    classDef cSrv fill:#e6f4ea,stroke:#188038
    classDef cOp fill:#fef7e0,stroke:#e37400
    classDef cRun fill:#f1f3f4,stroke:#5f6368
    class watcher,jxa cHost
    class sessions,results cSrv
    class api cOp
    class run cRun
```

## Quick start

```bash
make                        # Build and ad-hoc sign muon.dylib from muon.m.
python3 NeutrinOS.py        # Handler on https://127.0.0.1:1337
./test.sh                   # Inject into SafariForWebKitDevelopment
```

## Operator console

```
list | send <id> code='<base64>' | results <id> | history | help | quit
```

- `send` accepts exactly one format, `code='<base64>'` (single or double
  quotes), where the base64 is the JXA source.
- `results` prints the raw base64 output exactly as received. Decode it
  yourself.