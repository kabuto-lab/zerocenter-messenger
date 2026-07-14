#!/bin/sh
# ME55 launcher for Ubuntu Touch: start the node (WebSocket bridge) then
# open the chat UI in a WebView. $APPDIR (the click install dir) is
# READ-ONLY, so all writes (logs) go to the cache dir.
APPDIR="$(dirname "$(readlink -f "$0")")"
LOGDIR="${XDG_CACHE_HOME:-$HOME/.cache}/me55"
mkdir -p "$LOGDIR"
RELAY="/ip4/45.9.40.37/tcp/4001/p2p/12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9"
PORT=8787

# Start the node once; reuse it if the app is relaunched.
if ! pgrep -f "ME55 .*--webbridge $PORT" >/dev/null 2>&1; then
  "$APPDIR/ME55" --profile ut2 --webbridge "$PORT" --relay "$RELAY" \
      >"$LOGDIR/node.log" 2>&1 &
fi

# Wait (bounded, ~5s) for the ws bridge to accept before opening the UI.
i=0
while [ $i -lt 50 ]; do
  nc -z 127.0.0.1 "$PORT" 2>/dev/null && break
  i=$((i+1)); sleep 0.1
done

# Open the local UI in a WebView. webapp-container is UT's webapp runtime.
exec webapp-container \
  --store-session-cookies \
  --webappName=ME55 \
  --webappUrlPatterns="file:///*" \
  "file://$APPDIR/www/index.html" >"$LOGDIR/webapp.log" 2>&1
