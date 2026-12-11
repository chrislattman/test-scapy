# About

This is an example of how to extract login credentials from an HTTP POST request over an insecure connection. If using HTTPS, this would not work since payloads are encrypted with TLS. (This is a reminder to always use HTTPS when sending data over the Internet!)

This example also shows how [JWT](https://jwt.io/introduction) works. If a token is sent with a GET request (in the form of a HTTP cookie called "auth_token"), login will be approved without the need for entering a username and password. Click on the "Log out" button to expire the cookie.

Test this by creating a Python virtual environment and running

```
pip3 install -r requirements.txt
python3 app.py
```

Then in a second terminal, run

```
python3 sniffer.py
```

- `sniffer.py` uses the [Scapy](https://scapy.readthedocs.io/en/latest/usage.html) package
- On Linux/macOS, you will have to run `sudo -E python3 sniffer.py` if using default Scapy settings
    - On Linux/macOS, you have the ability to use the libpcap backend instead of Scapy's own raw sockets backend
    - On Windows, you are forced to use Npcap
- Set the environment variable `FILE_UPLOAD=1` if you want to enable file uploading on the website
    - However, Scapy wasn't designed to perform logic on packets while actively capturing them (Python is already slow)
    - You would need to capture an arbitrary amount of packets beforehand, then read them to construct the file that was uploaded
- To view the contents of a .pcap file from the command line, use `tcpdump` or `tshark`
- To view the contents of a .pcap file in a GUI, use Wireshark

If you want to use `sniffer.c` instead, run

```
conan profile detect --force
conan install . --lockfile=conan-<unix|win>.lock --output-folder=build --build=missing -s build_type=Debug
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=build/conan_toolchain.cmake [-DCMAKE_BUILD_TYPE=Debug]
cmake --build build [--config Debug] --target run-sniffer
```

- On Windows, you will need to additionally run the [Npcap installer](https://npcap.com/#download) because it installs a kernel driver in addition to the user space DLL

Visit http://127.0.0.1:5000 on a web browser, and enter any login credentials (it doesn't matter what they are). Once you hit "Submit", you will be shown a success page. Check the second terminal and you should see the credentials you just entered.

To do the same from the command line with `curl`:

```
# Log in (same as submitting the form). -c saves the auth_token cookie to cookies.txt
curl -c cookies.txt -d username=alice -d password=hunter2 http://127.0.0.1:5000/

# Log in with FILE_UPLOAD=1 (the form is then sent as multipart/form-data)
curl -c cookies.txt -F username=alice -F password=hunter2 -F filename=@data.pcap http://127.0.0.1:5000/

# Log in again with the saved cookie (JWT) instead of a username and password
curl -b cookies.txt http://127.0.0.1:5000/

# Log out (expires the cookie)
curl -b cookies.txt -c cookies.txt http://127.0.0.1:5000/logout

# Same as the "Send JSON" button
curl -H "Content-Type: application/json" -d '{"x": 5, "y": 6}' http://127.0.0.1:5000/testjson
```

- With `encrypt`, use `https://` instead of `http://` and add `-k`, since the certificate is self-signed

If you want to see what encrypted data looks like, add `encrypt` as an argument to both python3 commands, and run them again, e.g.

```
python3 app.py encrypt
```

and

```
python3 sniffer.py encrypt
```

- The Linux/macOS note applies here as well

If you want to test viewing decrypted HTTPS traffic, install [`mitmproxy`](https://mitmproxy.org/) preferably on some other computer than the device you're testing: `pipx install mitmproxy`

- mitmproxy works by routing all HTTP/S (and WebSocket) traffic through a proxy that you control
- This means any TLS handshake normally done between your device and a website is split up between your device and the mitmproxy server, and the mitmproxy server and the website (hence the mitm- prefix, meaning "man-in-the-middle")
- It gives you the ability to see decrypted HTTPS traffic in `tcpdump`-like fashion with `mitmdump` or on a webpage with `mitmweb`
- In order for this to work:
    - You will have to manually configure the HTTP proxy on your device to forward its HTTP/S traffic to the mitmproxy server
        - Alternatively, you could install a WireGuard client on your device and run `mitmweb --mode wireguard` on the other computer, which will generate a QR code that the device can use to configure its end
        - This approach is more thorough since ALL network traffic from the device is routed through the VPN, including traffic that would bypass the HTTP proxy: think of a mobile app that sends handcrafted HTTP requests using TCP sockets
    - You will need to install mitmproxy's valid CA (root) certificate on your device
- While mitmproxy is a handy tool, it's defeated by client certificate pinning, where the server expects a certain certificate from the client (this is rare)
