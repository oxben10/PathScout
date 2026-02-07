# PathScout 🔍

**PathScout** is a lightweight Burp Suite extension built for bug hunters who work with intel-driven testing. It lets you monitor network traffic for specific sensitive paths or keywords and maps every hit back to the original source (like a research tweet or a documentation leak).

## ✨ Key Features

- **Dynamic Watchlist:** Add patterns you want to monitor on the fly.
- **Source Attribution:** Keep track of *why* you are testing a path by saving the source link.
- **Import/Export:** Easily manage large wordlists of sensitive paths via CSV.
- **Search & Filter:** Find specific hits in large traffic logs instantly.
- **Repeater Integration:** Right-click any finding to send it directly to Repeater.
- **Clean UI:** No heavy colors or distracting alerts—just clean, actionable data.

## 🚀 Installation

1. Download `PathScout.py`.
2. Ensure **Jython** is configured in Burp Suite (`Extensions` -> `Options`).
3. In the `Extensions` tab, click **Add**, select **Python**, and load the script.
4. The **PathScout** tab will appear in your top bar.

## 🛠 Usage

1. **Populate your Watchlist:** Add paths like `/wp-json/`, `/.git/`, or `/api/v1/user/settings`.
2. **Browse:** Simply use your browser. PathScout works in the background.
3. **Analyze:** When a match is found, check the status code and the original source in the results table.
4. **Export:** Once you find potential vulnerabilities, export the hits for your report.

## 📜 License
This tool is for educational and ethical security testing purposes only.