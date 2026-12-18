# ghost-load

Thread pool deferred DLL execution with automatic post-callback unload.

## Mechanism

Standard DLL injection creates a remote thread (`CreateRemoteThread` / `NtCreateThreadEx`) or queues an APC (`NtQueueApcThread`), both of which fire high-signal ETW-TI kernel events and produce distinctive call stacks. This BOF eliminates both by executing through the existing thread pool.

The primitive chain:

1. **LdrLoadDll** loads the payload DLL. `DLL_PROCESS_ATTACH` runs on a pool worker thread with a stack indistinguishable from any legitimate thread pool work item.
2. If a named export is specified, it is called after `DLL_PROCESS_ATTACH` returns.
3. **TpCallbackUnloadDllOnCompletion** stores the HMODULE in the opaque `TP_CALLBACK_INSTANCE` structure. After the callback returns, the pool infrastructure calls `FreeLibrary` -- the DLL disappears from the PEB module list and its memory is freed.

Call stack during payload execution:

```
[0] payload.dll                -- DllMain or named export
[1] ntdll!TppWorkpExecuteCallback  (pool dispatch)
[2] ntdll!TppWorkerThread          (pool worker loop)
[3] kernel32!BaseThreadInitThunk   (standard thread start)
[4] ntdll!RtlUserThreadStart       (standard thread start)
```

No `CreateThread`, no `NtCreateThreadEx`, no APC, no context manipulation. No injection-indicative frames.

### Undocumented behavior (empirically confirmed, Windows 11 Build 26100)

- `TpCallbackUnloadDllOnCompletion` stores the HMODULE in `TP_CALLBACK_INSTANCE`. `FreeLibrary` is deferred until the callback actually returns, regardless of when the function is called within the callback.
- `TpDisassociateCallback` + `TpCallbackUnloadDllOnCompletion` can be called in either order without crashing.
- The DLL remains loaded and functional while the callback executes, even after `TpCallbackUnloadDllOnCompletion` has been called.
- No privilege requirement: behavior is identical under admin and standard user.

## Telemetry

### ETW-TI kernel events

| Event | Status |
|-------|--------|
| `ALLOCVM_REMOTE` | **None.** No remote memory allocation. |
| `WRITEVM_REMOTE` | **None.** No remote memory write. |
| `QueueApcThread` | **None.** No APC injection. |
| `SetContextThread` | **None.** No context manipulation. |
| `MapViewRemote` | **None.** All local operations. |
| Thread creation | **None.** Uses existing pool worker threads. |

The BOF itself generates **zero ETW-TI kernel events**. No Nt* syscalls are used -- all operations go through user-mode ntdll functions (Tp*, Ldr*).

### DLL load/unload events

| Event | Status |
|-------|--------|
| `LdrLoadDll` / `LoadLibrary` | Yes (unavoidable). Legitimate pattern -- indistinguishable from any DLL load. |
| `LdrUnloadDll` / `FreeLibrary` | Yes. Triggered by pool's deferred FreeLibrary, appears as normal DLL lifecycle. |

Both are standard DLL lifecycle events that occur thousands of times during normal system operation.

### Minifilter IRPs

None. No file I/O performed by the BOF itself.

### Kernel callbacks

| Callback | Status |
|----------|--------|
| `PsSetLoadImageNotifyRoutine` | Yes -- fires for the DLL load (unavoidable, legitimate). |
| `PsSetCreateProcessNotifyRoutine` | None. No process creation. |
| `PsSetCreateThreadNotifyRoutine` | None. No thread creation. |
| `ObRegisterCallbacks` | None. No handle to other processes. |

### Handle access masks

No process or thread handles are opened. All operations are local to the calling process.

### User-mode hook evasion

No Nt* syscalls are used by the BOF itself. All operations use standard user-mode ntdll exports (Tp*, Ldr*), resolved by PEB walk + DJB2 hash. EDR inline hooks on these functions remain effective. The primitive's evasion value is in its behavioral profile, not syscall-level hook bypass.

### Detection surface

- DLL load notification (`PsSetLoadImageNotifyRoutine`) fires for the payload DLL. The load pattern is legitimate (standard LdrLoadDll from a pool worker thread). Detection would require correlating the loaded DLL with the caller's memory type.
- DLL unload after a brief load-execute-unload cycle could be correlated by monitoring DLL lifetime. Few EDR products currently track this.
- The call stack at DLL load time shows the standard pool worker signature. No anomalous frames.
- No Sigma rules map to thread pool work item execution as a standalone technique.

## Build

```
make            # -> ghost_load.x64.o
make verify     # check for CRT helpers, DFR symbols, sensitive strings
make test       # standalone .exe for debugger testing
```

Requires `x86_64-w64-mingw32-gcc` (MinGW-w64 cross toolchain).

## Usage

```
# DllMain-only execution (DLL_PROCESS_ATTACH runs, then DLL auto-unloads)
inline-execute ghost_load.x64.o C:\path\to\payload.dll ""

# Named export execution (DllMain runs, then export runs, then DLL auto-unloads)
inline-execute ghost_load.x64.o C:\path\to\payload.dll RunPayload
```

Aggressor:

```
# DllMain-only
bof_pack($bid, "zz", $dllpath, "");

# Named export
bof_pack($bid, "zz", $dllpath, "RunPayload");
```

Args:
1. `z-string` -- full DLL path on target (e.g. `C:\Users\Public\payload.dll`)
2. `z-string` -- export function name (empty string = DllMain-only execution)

The named export must be `void fn(void)`. For payloads needing parameters, embed configuration in the DLL or use a shared-memory channel.

Output:
- Success: `OK <base_address>` (the DLL's base address prior to unload)
- Failure: `e1: 0x<status>` (pool setup) or `e2: 0x<status>` (DLL load/export)

## OPSEC notes

- Zero NTDLL$/KERNEL32$ DFR symbols in the COFF. All ntdll exports resolved via PEB walk + DJB2 hash.
- Zero plaintext API or DLL name strings in the binary.
- `objcopy --strip-unneeded` applied to all build outputs.
- No Nt* syscalls -- the entire BOF uses only user-mode ntdll functions, generating zero ETW-TI kernel events.
- No memory allocation, no memory protection changes, no cross-process activity.
- DLL load/unload events are unavoidable but appear as normal DLL lifecycle. Use DLL names and paths that blend into the target environment.
- The DLL is automatically removed from the PEB module list after execution. No manual cleanup required.
- Pairs with `ghost-write` for a full drop-execute-cleanup chain: ghost-write drops the DLL via paging I/O, ghost-load executes and auto-unloads it.

## License

MIT
