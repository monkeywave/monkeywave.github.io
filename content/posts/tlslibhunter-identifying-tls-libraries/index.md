+++
title = "Find the TLS process on Android with tlsLibHunter and friTap"
date = 2026-12-09T10:00:00+01:00
description = "Gemini answered our prompt on a Pixel 5. What can a loaded TLS library, a connected socket, and an Android service record tell us about the processes involved?"
author = "Daniel Baier"
tags = ["TLS", "Security Research", "Dynamic Analysis", "Android", "friTap", "tlsLibHunter"]
keywords = ["TLS", "Android", "process discovery", "friTap", "tlsLibHunter", "TLSKeyHunter", "HKDF", "PRF", "SSLKEYLOGFILE", "Frida"]
toc = true
showFullContent = false
draft = false
+++

In our test on a Pixel 5 running Android 14, Gemini answered our prompt. [friTap](https://github.com/fkie-cad/friTap/tree/v2.7.0) recorded [0 TLS keys from the running Gemini process](https://github.com/fkie-cad/friTap/blob/v2.7.0/docs/advanced/process-discovery.md#measured-example). The empty log alone could not explain the result.

During the same interaction, Android listed the Google app as the host of the foreground activity. We also observed a connected UDP socket on port 443 in that package. To interpret those observations, we had to return to a question our earlier work on TLSKeyHunter had left open. **What evidence links an app’s network activity to a particular process?**

## A label is evidence for a key derivation function

In our [TLSKeyHunter paper](https://doi.org/10.1016/j.fsidi.2025.301975), we started with a binary and asked where it derived TLS secrets. Many binaries lack symbols, so we could not rely on function names.

The client and server must derive the same keys. The protocol therefore specifies the text labels they use as input to the key derivation function (KDF). TLS 1.2 uses the pseudorandom function (PRF). TLS 1.3 uses the HMAC-based key derivation function (HKDF).

| Version | KDF | Examples of labels | Specification |
| --- | --- | --- | --- |
| TLS 1.2 | PRF | `master secret`, `key expansion` | RFC 5246, [8.1](https://www.rfc-editor.org/rfc/rfc5246.html#section-8.1) and [6.3](https://www.rfc-editor.org/rfc/rfc5246.html#section-6.3) |
| TLS 1.3 | HKDF | `c hs traffic`, `s ap traffic` | RFC 8446, [7.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.1) |

[RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) now replaces the two specifications, but the TLS 1.3 labels are the same. QUIC also uses these labels, because its handshake [is a TLS 1.3 handshake](https://www.rfc-editor.org/rfc/rfc9001.html).

A library must use the correct label. If it does not, it derives different keys and the handshake fails. Thus, the label `c hs traffic` in a binary is strong evidence for a TLS 1.3 key derivation. TLSKeyHunter finds the label and follows it through the data flow to the function that receives it as an argument. It then checks that this function is not only a wrapper.

Do not confuse these labels with the names in a key log, for example `CLIENT_HANDSHAKE_TRAFFIC_SECRET`. The [key log format](https://www.rfc-editor.org/rfc/rfc9850.html) uses such names to identify a line in a file. They are also useful evidence, but a TLS library can work without them.

{{< figure src="label-evidence.svg" width="660" class="flex flex-col items-center text-center" alt="TLS 1.2 labels are evidence for the PRF. TLS 1.3 labels are evidence for HKDF. TLSKeyHunter uses this evidence to find a function in a binary. The tlsLibHunter scan uses it to find a library in a process. One question stays open: which process opens the TLS connections?" caption="Figure 1. Read each TLS label alongside its key derivation function. Both rows describe what the binary contains. Process activity is a separate observation." >}}

### From the paper to tlsLibHunter

A key derivation label can help identify TLS code in a binary. We used the same observation in tlsLibHunter to recognize TLS libraries among the modules loaded by a process. Here, PID means process ID.

```sh
tlsLibHunter <PID> -m -l
```

The `-m` option selects a mobile device. The `-l` option lists the libraries and does not copy them. The scan first checks the name, the path, and the exported functions of each module. If these do not identify the module, the scan [searches the memory for the labels](https://github.com/monkeywave/tlsLibHunter/blob/v0.4.3/tlslibhunter/scanner/tls_indicators.py). It can thus find a TLS library that has an unknown name and no symbols.

A label is evidence, but it is not proof. In BoringSSL, for example, the TLS code in [`ssl/`](https://github.com/google/boringssl/blob/9ad24e37bd811266de61a78e96e79b115c74ce1a/ssl/tls13_enc.cc) contains the labels. The KDF is in [`crypto/`](https://github.com/google/boringssl/blob/9ad24e37bd811266de61a78e96e79b115c74ce1a/crypto/fipsmodule/tls/kdf.cc.inc). The Android system has these two parts in [different files](https://android.googlesource.com/platform/external/conscrypt/+/refs/tags/android-14.0.0_r1/Android.bp#516): `libssl.so` and `libcrypto.so`. A label can also be part of a message text.

The opposite is also true. A binary can store its labels in a different form, and the scan then finds no label.

### The question that a label cannot answer

To examine loaded libraries, we first had to select a process. On Android, several processes can contain the same library before we even open the app.

Android starts app processes from a parent process called the Zygote. Before it starts an app, the Zygote [loads the Java security providers](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/core/java/com/android/internal/os/ZygoteInit.java#228), including Conscrypt, Android’s TLS provider. A child process inherits the library even if it never opens a connection. Finding Conscrypt in memory therefore tells us little about which process handled a particular interaction.

## Where TLS runs on Android

On Windows, many programs use the system TLS library, Schannel. For these programs, one process is a good place to look. Research showed that you can find their TLS master secrets in the memory of [the LSASS process](https://www.blackhat.com/docs/us-16/materials/us-16-Kambic-Cunning-With-CNG-Soliciting-Secrets-From-SChannel.pdf). Android has no such central process. Each process that opens a TLS connection uses its own library and derives its own keys.

In one app process, you can find more than one TLS library:

- **Conscrypt** is the default TLS provider for Java and Kotlin code. It uses BoringSSL.
- **HttpEngine** is the network library Cronet, which Android supplies [in the tethering module](https://android.googlesource.com/platform/packages/modules/Connectivity/+/refs/tags/android-14.0.0_r1/Tethering/apex/Android.bp#54). On our Pixel 5, its file name was `libhttpengine.so`. Other versions use other names.
- **WebView** does its network operations [in the process of the app](https://chromium.googlesource.com/chromium/src/+/refs/tags/120.0.6099.1/android_webview/lib/aw_main_delegate.cc#312).
- **Libraries in the app package** are also possible, for example a private copy of BoringSSL or Cronet.

The library list describes one process. An action in an app can involve several processes in three common ways.

1. **The app runs its own components in separate processes.** With the [`android:process`](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/core/res/res/values/attrs_manifest.xml#509) attribute, a developer can move a component to a process such as `com.example.app:sync`.
2. **The app asks another app to do work.** We call a process in the other app a *delegate* when it does work on behalf of the first app.
3. **The app uses a shared service.** For example, DownloadProvider downloads files for many apps in the process [`android.process.media`](https://android.googlesource.com/platform/packages/providers/DownloadProvider/+/refs/tags/android-14.0.0_r1/AndroidManifest.xml#66). Chrome can show a web page for an app.

In cases 2 and 3, the app sends a request to a different process, usually through Binder or an intent. Binder is the Android mechanism for communication between processes. The app sends a description of the work. The other process then opens the connection, does the handshake, and keeps the keys.

{{< figure src="android-tls-map.svg" width="660" class="flex flex-col items-center text-center" alt="The diagram shows friTap attached to Gemini. No socket was observed in that process. An arrow marked hand-off connects the Gemini and Google app boxes. The search process has a UDP connection and the googleapp process has a TCP connection to Google servers on port 443. Each process derives its own keys. Google Play services, DownloadProvider, Chrome and netd are shared services for any app." caption="Figure 2. The UDP and TCP arrows show the connections observed during the Gemini session. The hand-off arrow shows how work could pass between the two packages. The records do not trace an individual prompt along that arrow." >}}

A socket record and an Android service record answer different questions. One describes a connection. The other can explain why two processes appear together while an app is in use.

## How tlsLibHunter finds the process

The `discover` command of tlsLibHunter collects these records. It does not search for labels, and it does not attach to a process by default. It reads the state of the device through the Android Debug Bridge (ADB) while you use the app. It takes a sample every two seconds and combines a maximum of five types of evidence. The numbers are the same as in Figure 4:

| Evidence | Source on the device | What it tells you |
| --- | --- | --- |
| {{< badge 1 >}} Processes | `ps` | Process names and IDs, and the Android user ID (UID) under which each process runs |
| {{< badge 2 >}} Sockets | `/proc/net/*`, `/proc/<pid>/fd` | Which process has a connection to a TLS port |
| {{< badge 3 >}} Bindings | `dumpsys activity oom` | Which process uses a service of another process |
| {{< badge 4 >}} App on the screen | `dumpsys activity activities` | Which package shows the user interface |
| {{< badge 5 >}} Mapped libraries | `/proc/<pid>/maps` | Which files with the name of a TLS library are in memory |

No single row is sufficient. The mapped library {{< badge 5 >}} is weak evidence, because the Zygote gives Conscrypt to all apps. A binding {{< badge 3 >}} shows a relation, but it does not show traffic. A socket {{< badge 2 >}} is the best evidence, but only if you read it correctly.

### A socket UID does not show the owner

Android gives each app a UID, and the kernel shows a UID for each socket. It is easy to conclude that the UID identifies the app that opened the socket. This is not always correct.

The Android DNS resolver shows why. It runs in the `netd` process. When an app needs an address, the resolver opens a socket for the DNS query. For a DNS query without encryption, it normally [gives the socket to the UID of the app](https://android.googlesource.com/platform/packages/modules/DnsResolver/+/refs/tags/android-14.0.0_r1/res_send.cpp#1068) with [`fchown()`](https://android.googlesource.com/platform/packages/modules/DnsResolver/+/refs/tags/android-14.0.0_r1/resolv_private.h#237). The kernel table now shows the UID of the app, but the socket is in `netd`. This example is not TLS, but it shows that a UID is not proof.

{{< figure src="socket-owner.svg" width="660" class="flex flex-col items-center text-center" alt="An app with UID 10234 sends a DNS query to netd. The netd process opens a socket to port 53 and changes its owner to UID 10234. If you use the UID, you select the app, which is wrong. If you use the inode and the file descriptors, you select netd, which is correct." caption="Figure 3. The UID gives a first indication. The inode identifies the process that has the socket." >}}

Thus, tlsLibHunter uses a second value. Each socket has an inode number, and `/proc/<pid>/fd` shows which process has this inode open. With root access, tlsLibHunter [searches for the inode](https://github.com/monkeywave/tlsLibHunter/blob/v0.4.3/tlslibhunter/discovery/engine.py#L241-L248) in the processes with the UID of the socket. If no such process has it open, tlsLibHunter does not use the socket as evidence for the app. Without root access, it can only connect a socket to a UID. Many processes can have the same UID, so the result is less exact.

### Evidence gives each process a role

tlsLibHunter then gives each process [a role](https://github.com/monkeywave/tlsLibHunter/blob/v0.4.3/tlslibhunter/discovery/engine.py#L445-L456). The role tells you how the process is related to the app, and what friTap does with it:

| Role | Meaning | friTap 2.7.0 |
| --- | --- | --- |
| `target` | Main process of the app | Installs hooks |
| `sibling` | Other process of the app, or a process with the same UID | Installs hooks |
| `delegate` | Process of another app that works for the target | Installs hooks |
| `sdk_sandbox` | Separate Android process for advertising SDKs of the app | Installs hooks, with [a limit](#limits) |
| `shared_system` | Service that works for many apps | Reports only |

The last row is a deliberate decision. Google Play services, for example, works for many apps. The keys from such a process do not show which app caused the traffic.

The `confirmed` field gives one more result. It is `true` if the process [has a TLS library that is sufficient evidence](https://github.com/monkeywave/tlsLibHunter/blob/v0.4.3/tlslibhunter/discovery/tls_libs.py#L164-L171). A private Cronet library is sufficient. A library that the Zygote gives to all apps is only sufficient together with a socket. The value `false` does not remove a process from the result.

### The result for Gemini

tlsLibHunter reported four processes for the [recorded Gemini session](https://github.com/monkeywave/tlsLibHunter/blob/v0.4.3/tests/test_discovery_engine.py) on the Pixel 5 running Android 14. In the table, `GSA` stands for the Google app package, `com.google.android.googlequicksearchbox`.

| Process | Role | Evidence |
| --- | --- | --- |
| `com.google.android.apps.bard` | `target` | None |
| `GSA:googleapp` | `delegate` | `net:tcp:443` |
| `GSA:interactor` | `delegate` | `oom_bound_by:GSA:search` |
| `GSA:search` | `delegate` | `net:udp-connected:443`, `foreground_host` |

For `:search`, the socket record identifies the process, while the activity record identifies the package on screen. Together they make the process a candidate for network activity during the interaction. For `:interactor`, the service binding tells us that `:search` used one of its services. Neither row tells us which connection carried our prompt.

{{< figure src="process-discovery.svg" width="660" class="flex flex-col items-center text-center" alt="tlsLibHunter reads processes, sockets, bindings, the app on the screen and mapped libraries from the Android device. Gemini gets the role target with no observed socket. The Google app search process gets the role delegate, with UDP port 443 and the app on the screen as evidence. The result is the profile gemini.json." caption="Figure 4. Two of the four rows appear here. The role describes the process’s relationship to Gemini. The evidence and gaps record what the sample could establish about that relationship." >}}

## Why the time of the attach is important

The table describes connections that already existed when Android reported them. The friTap measurement raises a separate question about when the observation began.

A TLS library derives the keys during the handshake. In Figure 5, {{< badge K >}} marks this moment. Cronet then keeps the connection open and uses it for many requests, {{< badge r1 box >}} to {{< badge r9 box >}}. If you attach after {{< badge K >}}, the hooks miss the handshake secrets of this connection. With only a key log, you usually cannot decrypt its requests. This also applies to the requests after the attach, {{< badge r5 box >}} to {{< badge r9 box >}}.

{{< figure src="late-attach.svg" width="660" class="flex flex-col items-center text-center" alt="A time line of one connection in the search process. The handshake derives the keys, and nine requests follow. With a late attach, friTap attaches after the fourth request and misses the keys. In the profile way, the hooks are active before the handshake and friTap captures the keys." caption="Figure 5. The correct process is not sufficient. The hooks must be ready before the handshake." >}}

There is a conflict here. A socket shows you the process only after the connection starts. But then it is too late for the keys of that connection. The solution has two steps: **first learn the processes, then start them again and capture.** The profile connects the two steps.

## Use the result in friTap 2.7.0

friTap 2.7.0 can use tlsLibHunter in two ways. In the direct way, friTap calls tlsLibHunter and then starts the capture. In the profile way, you create a profile file with tlsLibHunter and give it to friTap. The capture steps are the same.

{{< figure src="fritap-discovery.svg" width="660" class="flex flex-col items-center text-center" alt="In the direct way, fritap with the discover option takes a sample and then captures. In the profile way, tlsLibHunter discover writes gemini.json and fritap reads it with the profile option. Both ways use the same capture steps: gate the packages, stop the delegates, start the target, hook each new process, and resume the process. The result is keys.log. friTap only reports shared services." caption="Figure 6. Two ways into the same capture. friTap 2.7.0 reports shared services, but does not hook them." >}}

### Prepare the device

You need a test device with root access, a running `frida-server`, and ADB. Install the two tools on your computer:

```sh
pip install "friTap==2.7.0" "tlsLibHunter>=0.4.2"
```

Specify the tlsLibHunter version as shown. friTap 2.7.0 also accepts older versions, but versions before 0.4 do not have the `discover` command.

Find the serial number of your device with `adb devices`. Use it as `<SERIAL>` in the commands that follow. To find the package name of a different app, use `adb shell pm list packages`.

### Direct way: one command

Open Gemini on the device. Then start friTap:

```sh
fritap -m <SERIAL> -s --discover 20 -k keys.log com.google.android.apps.bard
```

Use the app for the next 20 seconds. Do the action that you want to examine, for example, send a prompt. After this time, friTap stops the delegates, starts Gemini, and captures the keys. Then do the same action again, because friTap did not capture the connections from the first 20 seconds. To stop the capture, press Ctrl+C.

Always include `-s`. This option makes friTap start the app. Without it, friTap attaches to the running app, and you lose the keys of its open connections.

The direct way is good for a first test. But friTap does not save the profile, and you cannot examine it before the capture starts.

### Profile way: create a profile and use it again

Open Gemini. Then find the processes with tlsLibHunter:

```sh
tlsLibHunter discover com.google.android.apps.bard --serial <SERIAL> \
    --duration 30 --write-profile gemini.json
```

Use the app during the 30 seconds. tlsLibHunter shows the processes and writes the profile to `gemini.json`. This is an extract for the recorded Gemini session. It shows one candidate and one gap, and it does not show all fields:

```json
{
  "schema": "tlslibhunter.profile/1",
  "target_package": "com.google.android.apps.bard",
  "gate_packages": [
    "com.google.android.apps.bard",
    "com.google.android.googlequicksearchbox"
  ],
  "candidates": [
    {
      "pid": 568,
      "process": "com.google.android.googlequicksearchbox:search",
      "package": "com.google.android.googlequicksearchbox",
      "role": "delegate",
      "evidence": ["net:udp-connected:443", "foreground_host"],
      "confirmed": false
    }
  ],
  "gaps": [
    {
      "code": "foreground_unverified",
      "detail": "foreground host not tied to the target's task"
    }
  ]
}
```

Examine three fields before you continue:

- **`gate_packages`** lists the packages that friTap gates. This means that friTap holds each new process of these packages until its hooks are ready. Packages with only shared services are not in this list.
- **`candidates`** lists each process with its role and its evidence. Examine the evidence of each delegate. If you do not know why it is there, repeat the command with `--baseline`.
- **`gaps`** lists the data that tlsLibHunter could not read. In this example, it could not show that Gemini opened the app on the screen. You can continue with this gap, because the socket is independent evidence. In this recording, `confirmed` is `false` because the data contain no list of mapped libraries.

Then give the profile to friTap:

```sh
fritap -m <SERIAL> -s --profile gemini.json -k keys.log com.google.android.apps.bard
```

friTap starts Gemini. Do the action in the app again. To stop the capture, press Ctrl+C. Then make sure that `keys.log` is not empty.

You can use the same profile for the next capture. After an update of an app or of Android, create a new profile. friTap 2.7.0 does not compare the versions in the profile with the device.

### What friTap does with the profile

The two ways use the same procedure. friTap [prepares the packages](https://github.com/fkie-cad/friTap/blob/v2.7.0/friTap/legacy/profile_capture.py#L158-L169) and then [starts the target](https://github.com/fkie-cad/friTap/blob/v2.7.0/friTap/legacy/session_manager.py#L233-L245). The numbers are the same as in Figure 6:

{{< badge 1 >}} friTap enables spawn gating for the packages in the profile. Spawn gating is a Frida function that holds a new process before the code of the app runs.

{{< badge 2 >}} friTap stops the delegate packages. This must be the second step, because Android can start the Google app again in approximately 0.1 seconds.

{{< badge 3 >}} friTap starts the target app.

{{< badge 4 >}} friTap installs its hooks in each new process of these packages while the process is on hold.

{{< badge 5 >}} friTap resumes the process. Its first handshake then occurs with the hooks in place.

A process from the profile can continue to run after step {{< badge 2 >}}. friTap attaches to it late and shows a warning. You do not get the keys of its open connections.

Step {{< badge 4 >}} must not take too long. Android stops a new process that does not report in time, [usually after 10 seconds](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/services/core/java/com/android/server/am/ActivityManagerService.java#559). For this reason, friTap waits a maximum of 6 seconds for its hooks. If they are not ready, friTap shows a warning and resumes the process. You can then lose the first keys.

With this procedure, the result for Gemini changes. The [friTap documentation](https://github.com/fkie-cad/friTap/blob/v2.7.0/docs/advanced/process-discovery.md#measured-example) reports the measurement on the Pixel 5:

| Capture | Result |
| --- | --- |
| Late attach to Gemini | 0 keys |
| Capture with a profile | Keys for all 10 handshakes at the start |

To decrypt the traffic, you also need a recording of the network packets, for example from `tcpdump` on the device. Start the recording before friTap. Then load the recording and `keys.log` in Wireshark.

To find out which process a key came from, add `-j events.jsonl`. Events from a hooked process then have the field `process_origin` with the PID, the process name, and the role. The key log has no field for this data. Keep the JSON file safe, because it can contain keys and decrypted data.

### Which way is correct for you?

| Your situation | Use |
| --- | --- |
| You want a fast first result | `--discover` |
| You want to examine the evidence before the capture | `--profile` |
| You do the same capture many times | `--profile` |
| You must keep a record of the selection | `--profile` |

If the profile does not contain the process that you expect, you have three options:

- Add `--baseline 10` to the `discover` command. Do not use the app for the first 10 seconds. tlsLibHunter then marks the sockets that open after this time.
- Add `--probe` to the `discover` command. tlsLibHunter then uses Frida to record the Binder interfaces that the app calls. This does not help with Gemini, because its own process does not run long enough.
- Add `--also-package <package>` to the `fritap` command. friTap then also gates this package.

## Limits

Evidence has limits, and you must know them before you use the result:

- **Short connections.** tlsLibHunter takes samples. It can miss a socket that is open for less than the sample interval.
- **No root access.** tlsLibHunter then cannot connect a socket to a process. It also cannot read the mapped libraries.
- **Shared services.** friTap 2.7.0 does not hook them. If an app gives a download to DownloadProvider, you do not get these keys.
- **Port numbers.** Port 443 is an indication of TLS or QUIC. It does not show the content or the cause of a connection.
- **USAP pool.** Android can prepare app processes before it needs them. This function is [off by default in AOSP](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/core/java/com/android/internal/os/ZygoteConfig.java#37), but a device can enable it. Such a process can avoid the spawn gate. friTap 2.7.0 gives a warning, but it does not change this setting.
- **SDK sandbox.** The [gate rule](https://github.com/fkie-cad/friTap/blob/v2.7.0/friTap/legacy/spawn_matching.py) of friTap 2.7.0 includes the process `<package>_sdk_sandbox` only if the profile lists it. If the sandbox did not run during the sample period, friTap does not hook it.

## Conclusion

In the Gemini session, Android reported a connected socket during the time we saw the Google app’s activity on screen. A service binding linked two processes in that package. We could account for their presence in the recording, but we could not tell which connection carried the prompt.

Our earlier work on [TLSKeyHunter](https://github.com/monkeywave/TLSKeyHunter) asked what TLS code a binary contains. The Gemini case shows why we also need to ask what a running process did during the observation period. An inherited copy of Conscrypt can be present in both an idle process and one with an active connection.

On this Pixel 5, friTap 2.7.0 recorded 0 keys from the running Gemini process in the first measurement. The profile-based measurement recorded keys for all 10 initial handshakes. Those counts describe the two captures on this device. Another app or Android version may involve different processes.

The examples in this post use [tlsLibHunter 0.4.3](https://github.com/monkeywave/tlsLibHunter/tree/v0.4.3) and [friTap 2.7.0](https://github.com/fkie-cad/friTap/tree/v2.7.0).
