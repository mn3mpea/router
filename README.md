# Router control app

An Android app that talks to a ZTE home gateway (ZXHN H188A family, the box WE/Telecom Egypt
hands out) through the same web interface its own admin page uses, and puts the parts that matter
on one screen.

## What it does

- Lists the devices on the network: name, IP, MAC, Wi-Fi or cable, and the vendor guessed from the MAC.
- Cuts a device's internet and puts it back (the router's MAC filter).
- Shows the line rate, the line status and the connection uptime as the router reports them.
- Reads and changes the Wi-Fi name, the Wi-Fi password, and hides the network name.
- Opens the router's own page inside the app for anything the app does not do itself.

## How it talks to the router

Two firmware families ship on these boxes, so the client detects which one answers:

- LUA: `/?_type=loginData&_tag=login_entry` returns `sess_token`, the password is
  `sha256(password + login_token)`, then `menuView` / `menuData` tags carry the data.
- LEGACY: the login page carries a token, `logintoken_lua.lua` gives the salt, and data lives
  under `common_page/<tag>`.

A rejected password is never retried, so the router's login lockout is not tripped.

## Honest limits

- Per-device data usage and per-device speed limits are not exposed by this firmware, and the app
  says so instead of showing a number it cannot know.
- Changing the admin password is done on the router's own page, which the app opens.
- The app was built and tested against a stand-in for the router's web interface, not against a
  physical box. If a screen comes back empty, open the router page from the app and use the log
  on the login screen to see what the router actually answered.

## Build

GitHub Actions builds the release APK on every push to `main` and attaches it to a release.
