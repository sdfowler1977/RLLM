# Android phone harness

Open **Agent settings → Skills → Devices → Android phone harness** and choose **Use with** for the active agent. Use an answer mode that can run operations. For a restricted profile, allow the required `device_shell_pair`, `device_shell_connect`, `device_shell_status`, `device_phone` and `device_shell_close` tools.

1. Turn on **Wireless debugging** on the phone and make sure it is reachable from the RLLM host. Use the phone's local IP on the same network or its reachable Tailscale IP for a tailnet connection. Follow the phone's Android wireless debugging requirements even when using Tailscale.
2. On the phone, open **Pair device with pairing code**. For a new RLLM installation, pair using the address, temporary pairing port, and code from that screen. RLLM uses its own sealed debugging identity.
3. Connect using the current port on the main **Wireless debugging** screen. Pairing and connection use different ports. The skill supplies an identity directory for pairing and connecting. On Android this identity lives in the selected workspace. Use the same workspace if you want to reuse the pairing.
4. Check the returned session and device model before making changes. The phone controls support reading device information, the foreground app, the app list and the UI hierarchy. They also support app launch, taps, swipes, common keys, and printable ASCII text. RLLM shows the exact action when its approval policy calls for review. Inspect the result before any dependent operation.
5. Close the session when finished. If the phone changes ports, use the new connection port. If the device forgets the identity, pair again.

RLLM connects directly using the reachable endpoint. It runs on Windows, Linux, or Android, including on the target phone when Android exposes a reachable local debugging service. The target must support Android wireless debugging, so this does not control an iPhone. No desktop Android Debug Bridge executable or web proxy is required. Access depends on Android's pairing and device permissions.
