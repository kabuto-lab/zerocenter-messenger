// ME55 WebSocket bridge shim.
//
// Reimplements the tiny slice of the Tauri 2 JS API that dist/index.html
// uses — `window.__TAURI__.core.invoke(method, params)` and
// `window.__TAURI__.event.listen(event, cb)` — on top of a localhost
// WebSocket served by the Rust node (`ME55 --webbridge <port>`,
// src/webbridge.rs). Loaded BEFORE the app's inline script so
// `window.__TAURI__` already exists when the app destructures it.
(function () {
  "use strict";

  var PORT = 8787; // must match the --webbridge port the launcher passes
  // Longer than the 30 s after which the node side answers with an error itself.
  var REPLY_MS = 35000;
  var URL = "ws://127.0.0.1:" + PORT + "/";
  var token = window.__ME55_BRIDGE_TOKEN__;
  delete window.__ME55_BRIDGE_TOKEN__;
  var hasToken = typeof token === "string" && /^[0-9a-f]{64}$/i.test(token);

  var ws = null;
  var connected = false;
  var nextId = 1;
  var pending = new Map();      // id -> {resolve, reject}
  var listeners = Object.create(null); // event -> [cb]
  var outbox = [];             // frames queued while (re)connecting
  var authTimer = null;

  function flush() {
    while (connected && outbox.length) {
      ws.send(outbox.shift());
    }
  }

  function connect() {
    ws = new WebSocket(URL);
    ws.onopen = function () {
      ws.send(JSON.stringify({ type: "authenticate", token: token }));
      authTimer = setTimeout(function () { try { ws.close(); } catch (e) {} }, 5000);
    };
    ws.onclose = function () {
      connected = false;
      clearTimeout(authTimer);
      // Fail any in-flight requests so callers don't hang forever.
      pending.forEach(function (p) { clearTimeout(p.timer); p.reject(new Error("bridge disconnected; outcome may require refresh")); });
      pending.clear();
      outbox = [];
      setTimeout(connect, 1000); // node still booting / restarted — retry
    };
    ws.onerror = function () { try { ws.close(); } catch (e) {} };
    ws.onmessage = function (ev) {
      var m;
      try { m = JSON.parse(ev.data); } catch (e) { return; }
      if (!connected) {
        if (m.authenticated === true) {
          clearTimeout(authTimer); connected = true; flush();
        } else { try { ws.close(); } catch (e) {} }
        return;
      }
      if (m.event) {
        var cbs = listeners[m.event] || [];
        for (var i = 0; i < cbs.length; i++) {
          try { cbs[i]({ event: m.event, payload: m.payload }); } catch (e) {}
        }
        return;
      }
      var p = pending.get(m.id);
      if (!p) return;
      pending.delete(m.id);
      clearTimeout(p.timer);
      if (m.ok) p.resolve(m.result);
      else p.reject(new Error(m.error || "bridge error"));
    };
  }
  if (hasToken) connect();

  function invoke(method, params) {
    return new Promise(function (resolve, reject) {
      if (!hasToken) { reject(new Error("private bridge session is unavailable")); return; }
      if (pending.size >= 64) { reject(new Error("bridge request limit reached")); return; }
      var id = nextId++;
      var timer = setTimeout(function () {
        pending.delete(id);
        outbox = outbox.filter(function (frame) { try { return JSON.parse(frame).id !== id; } catch (e) { return false; } });
        reject(new Error("bridge request timed out; refresh before retrying"));
      }, REPLY_MS);
      pending.set(id, { resolve: resolve, reject: reject, timer: timer });
      var frame = JSON.stringify({ id: id, method: method, params: params || {} });
      outbox.push(frame);
      flush();
    });
  }

  function listen(event, cb) {
    (listeners[event] || (listeners[event] = [])).push(cb);
    // Tauri's listen() resolves to an unlisten function.
    return Promise.resolve(function () {
      listeners[event] = (listeners[event] || []).filter(function (x) { return x !== cb; });
    });
  }

  window.__TAURI__ = {
    core: { invoke: invoke },
    event: { listen: listen }
  };
})();
