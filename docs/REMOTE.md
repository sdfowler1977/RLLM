# Full remote control

Full remote control lets a linked device run every RLLM feature that the host computer shows. This includes chats, models and providers, agents, rules, permissions, services, devices and settings. The device operates the host's real interface, not a reduced copy of it.

## Hosts and devices

- **Host:** the desktop app (Linux window) or a headless `--linked` / `--stdio` instance. Android cannot be a host.
- **Controller:** any RLLM app (Android or desktop) that is linked to the host.
- **Platform limitation:** the Windows desktop window does not process linked actions. This is unchanged from before this feature. Use the Linux window or a headless host to be controlled.

## Pairing

1. On the host, open the sharing dialog and start sharing. The host listens on port 38471.
2. Choose one of two ways to pair:
   - **Shared code:** every device that uses this code has full control.
   - **Paired devices:** create a separate code for each device, up to 16 devices. Each code is shown only once. You can revoke one device without affecting the others.
3. On the controller, apply the code. In the linked view, choose **Full remote control**.

Sharing and pairing can only be managed on the host. When the host's sharing dialogs are open, controllers see a "Host only" notice instead. Controllers also cannot start or stop sharing, or create or revoke pairings.

## What happens in remote mode

- The controller shows the host's full interface, rendered natively. Every tap or form submission is sent to the host as the same event a local click would produce. The host's own dispatcher then checks it against the host's current state.
- The host accepts only events that its current interface actually offers. It runs one action at a time.
- While a task is running, the controller can send guidance to the running agent or cancel the task. Other actions wait until the task finishes.
- Native pickers and system dialogs (files, folders, voice, sign-in) open on the host computer, not on the controller.
- **Secrets are write-only.** The host never sends saved keys or tokens. A secret field shows "saved on desktop". If you leave it blank, the saved value is kept. If you enter a value, it replaces the saved one.
- Device-specific inputs (phone access, gateway status, connection keys and similar) are never accepted from a controller.
- Updates arrive by short polling. While the host is busy, each request waits up to about 1.5 s for the interface to change. Large interfaces are sent in chunks.
- Each sealed request is limited to 196,608 bytes. This bounds how much text you can send in one action.
- To leave remote mode, choose **Exit remote** (it appears in the tab bar, the composer menu and every dialog). **Refresh** fetches the host interface again.

## Security

- Every request and reply is sealed with the shared key or the device's own key. The host answers with the key that matched.
- Use the link only on a private LAN or a private overlay network. Never forward port 38471 to the internet.
- Anyone who holds the shared code or a device code has full control of the host. Revoke devices you no longer use. Stopping sharing invalidates the shared code and removes all device pairings. Starting again creates a new shared code.
- This feature has not had an independent security review.
