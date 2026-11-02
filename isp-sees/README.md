# isp-sees

Watch, live, which sites your internet provider sees you open.

Connect an iPhone to a Mac with a cable, run one command and use the phone as usual. Every site name the phone sends out in the clear appears on a dashboard on the Mac within a second. Turn on a WireGuard VPN and the list stops: the dashboard switches to showing the one encrypted tunnel your provider can still see.

Captured traffic stays on your Mac. The dashboard is a local page at `http://127.0.0.1:8765` and loads nothing from the internet.

## What your provider sees

Without a VPN, your provider sees the name of every site and app server your phone connects to, when it connects, and how much data moves. It does not see the pages, messages or passwords inside HTTPS.

With a VPN, it sees one encrypted connection to the VPN server's IP address, plus timing and volume.

## Requirements

- A Mac with Xcode installed from the App Store. Open Xcode once after installing so it finishes setting up.
- An iPhone and a cable.
- Python 3. It comes with Xcode.

## Run it

```
pip3 install --user cryptography
sudo python3 isp_sees.py
```

1. Connect the iPhone, unlock it and tap "Trust" if it asks.
2. Run the commands above and enter your Mac password.
3. The dashboard opens in your browser. Open any site or app on the phone.

Stop with Ctrl+C.

The `cryptography` package lets the script read site names in HTTP/3 (QUIC) traffic, which YouTube, Instagram and Google use a lot. Without it the script still works, but misses those connections when the phone didn't do a plain DNS lookup first.

Other modes:

```
sudo python3 isp_sees.py --mac             # this Mac's own traffic
sudo python3 isp_sees.py --udid <UDID>     # if the iPhone isn't found automatically
python3 isp_sees.py --pcap capture.pcap    # replay a saved capture
python3 isp_sees.py --help                 # everything else
```

## Dashboard keys

- Space pauses the feed.
- H blurs site names, so you can record a video without showing your history.
- C clears everything and starts the count again.

## Recording a before and after

1. Turn off iCloud Private Relay on the iPhone for the "before" part (Settings, your name, iCloud, Private Relay). Private Relay sends Safari through Apple's relays, so the provider sees only Apple's relay servers for Safari.
2. Browse for a minute and let the list fill up.
3. Press C, turn the VPN on and browse again. The feed stays empty and the dashboard shows the tunnel.

## How it works

Apple's `rvictl` tool, installed with Xcode, creates a network interface on the Mac (`rvi0`) that mirrors the iPhone's traffic. The script reads that interface with `tcpdump` and looks at the three places where a site name travels unencrypted:

- DNS lookups on port 53.
- The server name (SNI) at the start of every HTTPS connection.
- The first packets of HTTP/3 (QUIC) connections. These are encrypted with keys derived from the packet itself (RFC 9001), so anyone on the path can decrypt them, and the script does the same.

It recognises WireGuard by its message types and sizes. Traffic inside VPN interfaces on the phone (`utun`, `ipsec`) is left out, because your provider never sees it. Pass `--include-tunnels` to show it anyway.

## Limits

- If the phone uses encrypted DNS, or a site uses Encrypted Client Hello (ECH), those names are hidden from your provider and from this tool too.
- Trackers are matched against a short built-in list, not a full blocklist.
- macOS only for live capture. On other systems you can replay a `.pcap` file or pass `--iface`.

## License

MIT
