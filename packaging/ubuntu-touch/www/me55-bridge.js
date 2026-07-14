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
  var URL = "ws://127.0.0.1:" + PORT + "/";

  var ws = null;
  var connected = false;
  var nextId = 1;
  var pending = new Map();      // id -> {resolve, reject}
  var listeners = Object.create(null); // event -> [cb]
  var outbox = [];             // frames queued while (re)connecting

  function flush() {
    while (connected && outbox.length) {
      ws.send(outbox.shift());
    }
  }

  function connect() {
    ws = new WebSocket(URL);
    ws.onopen = function () {
      connected = true;
      flush();
    };
    ws.onclose = function () {
      connected = false;
      // Fail any in-flight requests so callers don't hang forever.
      pending.forEach(function (p) { p.reject(new Error("bridge disconnected")); });
      pending.clear();
      setTimeout(connect, 1000); // node still booting / restarted — retry
    };
    ws.onerror = function () { try { ws.close(); } catch (e) {} };
    ws.onmessage = function (ev) {
      var m;
      try { m = JSON.parse(ev.data); } catch (e) { return; }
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
      if (m.ok) p.resolve(m.result);
      else p.reject(new Error(m.error || "bridge error"));
    };
  }
  connect();

  function invoke(method, params) {
    return new Promise(function (resolve, reject) {
      var id = nextId++;
      pending.set(id, { resolve: resolve, reject: reject });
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
