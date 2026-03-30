[README.md](https://github.com/user-attachments/files/26357332/README.md)
# ShieldOS — Build Instructions

## Your project folder should look like this:
```
shieldos/
├── index.html
├── main.js
├── package.json
└── README.md
```

---

## Step 1 — Open Command Prompt in this folder
- Hold Shift and right-click the shieldos folder
- Click "Open in Terminal" or "Open PowerShell window here"

## Step 2 — Install dependencies
```
npm install
```
Wait for it to finish (may take a minute).

## Step 3 — Test the app live
```
npm start
```
This opens the ShieldOS window. Close it when you're happy.

## Step 4 — Build the .exe
```
npm run make
```
Wait for it to finish. When done, find your installer at:
```
out/make/squirrel.windows/x64/ShieldOS-1.0.0 Setup.exe
```

Double-click that file to install ShieldOS on your PC!

---

## Notes
- The first build takes longer (~2-5 mins) as it downloads Electron
- You can edit index.html anytime to change the UI
- Run `npm start` to preview changes before rebuilding
