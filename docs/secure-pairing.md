# Secure Pairing v1 for Windows and Android

[Español](USAGE_ES.md#emparejamiento-seguro) · [Stop sharing](#stop-sharing-and-recover) · [Verification](#verification-record)

Use builds of both USBAnywhere and USBAnywhere-Android that include this unreleased feature. The target is Windows 11 x64 with the existing signed USB/IP driver and an Android 10+ USB host with OTG, Android Keystore and TLS 1.3. Windows gates this mode on [Schannel support](https://learn.microsoft.com/en-us/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-). Other features keep their existing OS requirements.

```text
Physical key ← USB/OTG → Android USB host
                               ↕
                     Wi-Fi · mutual TLS 1.3 · TCP 3243
                               ↕
Windows app ↔ signed driver ↔ loopback ↔ Windows pairing service
```

Keep both apps running on the same reachable Wi-Fi network. Guest Wi-Fi may isolate clients. No hotspot, cloud account, subscription, SSH changes or key reconfiguration are required. **Touch the physical key at the phone when prompted.** Approve only requests you initiated.

## Set up once

1. Close other USB/IP work and remove kernel boot attachments via the device context menu. Approving a phone closes existing USB/IP sessions and stops driver retries. Windows supports one active secure phone per user.
2. On Android open **Settings → Secure only**. In Windows open **Pair** and enter the phone's IPv4 address from its local screen.
3. Copy or type the PC's full SHA-256 fingerprint into **PC fingerprint** on Android. Compare every digit against the trusted PC screen, check the confirmation box and select **Approve PC**.
4. Transfer the phone fingerprint in the opposite direction. Compare all 64 digits against the trusted phone screen. Check the Windows confirmation and choose **Approve phone**.
5. Plug the device into the phone. On Android's **Server** tab grant USB permission, select just the intended device and start sharing. Refresh the Windows device list.
6. Connect the listed device or choose **Add to Favorites** and explicitly allow automatic reconnection. **Attach mode → Manual** stops automatic attempts. **Always** uses the running app's monitor. Windows startup settings are unchanged.

### Reconnect and status

| Windows status or symptom | Meaning and action |
| --- | --- |
| Paired | Approval is saved. There is no live session. |
| Checking mutual TLS | A new operation is in progress. |
| Verified | The latest DEVLIST reply was authenticated. The list can be empty. That connection closes after listing. |
| Attached | The driver is connected through the authenticated IMPORT channel. |
| Secure connection failed | Check Wi-Fi, the server, TCP 3243, the signed driver and Android USB permission. The monitor backs off from 2 to 15 seconds for temporary failures. |
| Trust check failed | Check both clocks, certificates, approval and TLS support. Automatic attempts stop. An immediate close before the first authenticated reply can also mean a rejected PC. Verify both screens and use **Re-pair phone**. |
| No unique device match | Share only the intended device and refresh. USB/IP DEVLIST lacks a physical serial. Windows requires a unique match for the saved VID/PID and revision even if a bus number is reused. |
| Pairing failed | Check storage access, driver retries and kernel boot attachments. Resolve the problem before retrying. |

On replug or wake, Android may need fresh USB permission or a new local selection. Windows checks a fresh authenticated list for each opted-in favourite. With **Match by VID:PID** enabled, a unique match may follow a changed bus ID. USB identifiers alone cannot distinguish identical physical keys.

**Automatic connection requires both approvals and a local USB grant.** Keep the Android server running and leave Windows automatic favorites enabled (`AutoConnectFavorites`, on by default). Choose **Always** for the intended favorite. Starting the Android service on insertion is a separate opt-in. If the server was stopped, open Server and grant permission if needed.

**No unique readable serial** means selection lasts for the current attachment only. Select the device again after unplugging or Android process restart. Duplicate serials can clear a saved selection. Windows cannot use a reused bus number or VID/PID to restore Android authorization.

Windows compares the listed VID/PID and revision with the IMPORT response before passing it to the driver. A mismatch stops attachment. Refresh and check the device on the phone. If a saved favorite lacks the revision or the device firmware changed, remove that favorite and add it again from the verified list. A persistent difference between Android's reported version and USB descriptor requires investigation.

On suspend Windows closes secure tunnels even when the ordinary auto-detach setting is off. On wake only eligible favorites reconnect. Use test data for diagnostics. Windows private diagnostic bundles omit raw logs and device lists.

For an address change edit the address in **Pair**, compare the fingerprints and re-pair. Favourites follow the same pair of certificates. A different identity requires new approval and new favourite consent. Neither DNS nor discovery migrates a pin.

## Stop sharing and recover

- Disconnect in Windows or stop sharing on Android. **Forget USB selection** removes the Android selection. **Revoke PC** ends access on the phone. **Forget phone** cancels Windows sessions and retries.
- For a lost or expired PC identity select **Replace PC key**, revoke the old PC on Android and approve the replacement. When changing the phone key, approve the new phone fingerprint on Windows. Verify both trusted screens again.
- For rollback, remove secure favourites, stop sharing, revoke and forget on both sides before installing an earlier build. Keep the key unplugged. Older clients do not enforce this policy.
- For separate legacy use, forget the phone, choose **Legacy server** explicitly and use an unrelated numeric address. Windows retains previously protected addresses to block stale routes. Broadcast discovery and automatic scans remain disabled while these reservations exist. Android's legacy mode is a separate decision.

## Protocol and trust boundary

Both apps generate independent OS-protected P-256 ECDSA signing keys and finite self-signed certificates signed with SHA-256. The phone leaf has only the serverAuth extended key usage, the PC leaf only clientAuth. The fingerprint is SHA-256 over the **complete DER leaf**, encoded as 64 lowercase hexadecimal characters. Entry accepts either case, spaces and colons and requires exactly 32 decoded bytes. An IP address, a USB ID, a network response, a six-digit code or a UA2 token cannot grant trust.

The Windows key is non-exportable and lives in per-user CNG. Its certificate lasts two years. The Windows user's registry holds the public certificate, approval and reserved addresses, independently of portable config and legacy pairing. Windows initiates each connection to Android on TCP 3243. Both require TLS 1.3, peer key possession, an exact pin, valid dates and the correct role. Verification is local to this feature. No machine roots, early data or weaker retry are used. Windows [disables TLS resumption](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslclientauthenticationoptions.allowtlsresume?view=net-9.0) and cancels transports on trust changes.

[USB/IP](https://docs.kernel.org/usb/usbip_protocol.html) runs directly inside TLS at version `0x0111`, in network byte order, with no additional preamble.

- DEVLIST sends `01 11 80 05 00 00 00 00`. Windows checks the reply operation, status, bounded count, 312-byte descriptors and interface records. Android lists only locally permitted shares.
- A fresh authenticated connection carries IMPORT for one selected bus ID. The reply must describe the requested device. USB transfers continue on the same stream. Android controls sharing locally. Secure operations omit remote PAIR, BIND, UNBIND, inventory probes, unprotected handoff and ports 3240 and 3241.
- Native IOCTL and CLI attachments use an exclusive, dynamically allocated IPv4 loopback listener. It accepts one connection with a short deadline and checks the exact IMPORT request. Windows verifies the VHCI port, host, service port and bus ID. There is no kernel persistence or driver-side retry for secure devices.
- The driver leg is plaintext. Loopback cannot authenticate a local process. Another process could race the driver, disrupt a connection or access USB traffic. Trust both endpoints and the shared USB device. A compromised endpoint or a process running as your Windows user can use the privileges of that endpoint.

Legacy `--pair`, six-digit and `UA2:` pairing use plaintext control. Optional server pinning protects attach and transfers with TLS 1.2 or 1.3. Listing and control remain plaintext. Without a TLS pin, USB data is plaintext too. Avoid legacy USB/IP for sensitive devices.

## Verification record

Use a clean checkout with pinned submodules for the full solution. A client-only run needs neither submodule. Run from the Windows root with .NET SDK 9.0.x and PowerShell 7.4+. The existing Windows PR job runs the hardware-free suite. Tests generate disposable identities and need no administrator rights, test signing or driver.

```powershell
git rev-parse HEAD
dotnet --version
dotnet restore USBAnywhere.sln
dotnet build USBAnywhere.sln -c Release --no-restore
dotnet test USBAnywhere.sln -c Release --no-build --verbosity normal
git diff --check
```

Expect successful restore and build, zero failures, zero skips and no whitespace errors. For client-only testing run `dotnet test client/tests/USBAnywhere.Tests -c Release`. On Linux, run the existing PR checks with .NET 9 and ShellCheck.

```sh
dotnet restore linux/tests/USBAnywhere.Linux.Tests/USBAnywhere.Linux.Tests.csproj
dotnet build linux/src/USBAnywhere.Linux/USBAnywhere.Linux.csproj -c Release
dotnet test linux/tests/USBAnywhere.Linux.Tests/USBAnywhere.Linux.Tests.csproj -c Release
shellcheck --severity=error packaging/linux/build-linux-packages.sh
```

### Paired JVM test

Review the local Android checkout, Gradle wrapper, build scripts, test entry points and dependencies before running them. Use JDK 17 and the Android SDK required by that checkout (compile SDK 37). The launcher checks the checkout origin and two reviewed entry point checksums. Review any changes before updating the checksums. These checks do not establish trust in the rest of the checkout.

```powershell
git -C ..\USBAnywhere-Android rev-parse HEAD
.\tools\Test-SecurePairing.ps1 -AndroidRepo ..\USBAnywhere-Android
```

The launcher uses a private temporary directory and isolated Android sources. Windows writes `client.sha256` and starts Android's `tools/Start-SecurePairingPeer.ps1 -WorkDir <path>`. The JVM listens on an ephemeral loopback port and writes `ready.json` atomically with integer `port` and lowercase `serverSha256`. Both files use UTF-8 without BOM. Windows verifies mutual TLS 1.3, DEVLIST with one synthetic device at `1-2`, IMPORT on a fresh connection through the production loopback bridge, a verified GET_CONFIGURATION transfer, denial of an unapproved PC and a wrong phone pin, then a final positive control. Expect PASS and exit code 0. A missing counterpart is pending. Timeouts and failed assertions return nonzero. The launcher signals `stop` and cleans up. Test ports cannot be set in production.

The simulated driver sends USB/IP CMD_SUBMIT. Android parses the request with its production command reader and a synthetic device returns configuration 1 through the production RET_SUBMIT writer. Windows verifies the command, sequence, status, length, error count and payload. The peer checks that the USB lease was released before server shutdown. Real driver attachment, Android Keystore, hardware USB transfers and physical touch remain separate device checks.

| Evidence to record | Revision, platform or link | Pass / fail / pending |
| --- | --- | --- |
| Windows work | Commit, OS build, SDK, PowerShell | Pending |
| Android work | Commit, OS or JVM, SDK and Gradle | Pending |
| Windows solution and Linux checks | Local totals including skips | Pending |
| Paired loopback | Exact revisions of both clean trees | Pending |
| Hosted Windows and Linux jobs | CI links | Pending |
| Hosted Android jobs | CI links | Pending |
| Human review and maintainer approval | Reviewer and approval links | Pending |

### Physical-device checklist

Use test hardware. Never reset the key, change a PIN, enrol credentials or alter SSH access. Use synthetic traffic for diagnostics. Keep real fingerprints, pairing records, keys, addresses, serials, usernames, paths, USB payloads and raw captures out of shared reports.

| Action | Expected result | Outcome |
| --- | --- | --- |
| Compare both screens, approve both peers and share only the test key | Verified list contains only the approved device | Pending |
| Opt into automatic connection and attach | One authenticated attachment | Pending |
| Open Windows **Settings → Accounts → Sign-in options → Security key → Manage** | Touch the physical key when requested. Close without making changes | Pending |
| Unplug and replug | Prompt release, then one verified attachment after Android permits it | Pending |
| Interrupt and restore Wi-Fi | One verified attachment after recovery | Pending |
| Sleep and wake the PC | One fresh verified attachment | Pending |
| Revoke on Android during use | Immediate disconnect and no reattachment without valid approvals | Pending |
| Re-approve, then forget in Windows | Disconnect, no retries and no legacy fallback after restart | Pending |
| Stop the Android server and unplug | No active share | Pending |

Before merging, recheck both main branches, run the paired test on the proposed revisions and obtain human review and maintainer approval. Report security problems privately under [SECURITY.md](../SECURITY.md).
