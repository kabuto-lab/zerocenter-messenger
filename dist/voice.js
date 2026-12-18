'use strict';
// Voice messages: recording, unsent-recording tray and playback.
// Loaded by one line at the end of app.js, which passes the few application
// functions used here. Everything on screen that comes from outside (names,
// errors, durations) is written with textContent; innerHTML only ever receives
// constant icons.
(function () {
  // The single place for limits. V5 reconciles these with the V0 ADR.
  const LIMITS = Object.freeze({
    maxDurationMs: 5 * 60 * 1000,
    minDurationMs: 500,
    maxBytes: 1024 * 1024,
    sizeReserveBytes: 64 * 1024, // Stop this early: the last chunk arrives after stop().
    bitsPerSecond: 24000,
    chunkMs: 1000,
    stopTimeoutMs: 3000,
    warnBeforeEndMs: 10 * 1000,
    swipeCancelPx: 96,
  });
  const FORMATS = Object.freeze(['audio/webm;codecs=opus', 'audio/ogg;codecs=opus']);
  const COMMANDS = Object.freeze({send: 'send_voice_message', load: 'get_voice_blob'});
  const PROGRESS_EVENT = 'voice-send-progress';
  const FINAL_DELIVERY = new Set(['acknowledged', 'failed', 'expired']);

  // Official VKCOM/icons, MIT, commit 750d7af55c69a1299923d6422b0f04c21fe60aaa:
  // voice_outline_28, play_28, pause_24, stop_24, delete_outline_28.
  const svg = (size, path) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" class="vk-icon" aria-hidden="true" focusable="false">${path}</svg>`;
  const ICONS = Object.freeze({
    mic: svg(28, '<path fill-rule="evenodd" clip-rule="evenodd" d="M18 13V8a4 4 0 0 0-8 0v5a4 4 0 0 0 8 0ZM14 2a6 6 0 0 0-6 6v5a6 6 0 0 0 12 0V8a6 6 0 0 0-6-6ZM5.539 16.227a1 1 0 0 1 1.347.431 8 8 0 0 0 14.223.011 1 1 0 1 1 1.777.918A10 10 0 0 1 15 22.95l.001.054-.01 3a1 1 0 0 1-2-.008l.01-3 .001-.046a10 10 0 0 1-7.894-5.377 1 1 0 0 1 .432-1.346Z"/>'),
    play: svg(28, '<path d="M21.65 11.923c1.181.682 1.772 1.023 1.97 1.467.173.388.173.832 0 1.22-.198.444-.789.785-1.97 1.467L11.6 21.874c-1.181.681-1.772 1.022-2.257.971a1.5 1.5 0 0 1-1.057-.61C8 21.842 8 21.16 8 19.797V8.203c0-1.363 0-2.044.286-2.438a1.5 1.5 0 0 1 1.057-.61c.485-.05 1.076.29 2.257.971l10.05 5.797Z"/>'),
    pause: svg(24, '<path d="M6 6.6c0-.56 0-.84.109-1.054a1 1 0 0 1 .437-.437C6.76 5 7.04 5 7.6 5h.8c.56 0 .84 0 1.054.109a1 1 0 0 1 .437.437C10 5.76 10 6.04 10 6.6v10.8c0 .56 0 .84-.109 1.054a1 1 0 0 1-.437.437C9.24 19 8.96 19 8.4 19h-.8c-.56 0-.84 0-1.054-.109a1 1 0 0 1-.437-.437C6 18.24 6 17.96 6 17.4V6.6Zm8 0c0-.56 0-.84.109-1.054a1 1 0 0 1 .437-.437C14.76 5 15.04 5 15.6 5h.8c.56 0 .84 0 1.054.109a1 1 0 0 1 .437.437C18 5.76 18 6.04 18 6.6v10.8c0 .56 0 .84-.109 1.054a1 1 0 0 1-.437.437C17.24 19 16.96 19 16.4 19h-.8c-.56 0-.84 0-1.054-.109a1 1 0 0 1-.437-.437C14 18.24 14 17.96 14 17.4V6.6Z"/>'),
    stop: svg(24, '<path fill-rule="evenodd" clip-rule="evenodd" d="m5.30518 6.52883c-.30518.59895-.30518 1.38302-.30518 2.95117v5.04c0 1.5681 0 2.3522.30518 2.9512.26845.5268.69679.9552 1.22365 1.2236.59895.3052 1.38302.3052 2.95117.3052h5.04c1.5681 0 2.3522 0 2.9512-.3052.5268-.2684.9552-.6968 1.2236-1.2236.3052-.599.3052-1.3831.3052-2.9512v-5.04c0-1.56815 0-2.35222-.3052-2.95117-.2684-.52686-.6968-.9552-1.2236-1.22365-.599-.30518-1.3831-.30518-2.9512-.30518h-5.04c-1.56815 0-2.35222 0-2.95117.30518-.52686.26845-.9552.69679-1.22365 1.22365z"/>'),
    trash: svg(28, '<path fill-rule="evenodd" clip-rule="evenodd" d="M10.944 9.502a1 1 0 0 0-.943 1.053l.5 9a1 1 0 0 0 1.998-.11l-.5-9a1 1 0 0 0-1.055-.943Zm6.111 0A1 1 0 0 1 18 10.555l-.5 9a1 1 0 0 1-1.997-.11l.5-9a1 1 0 0 1 1.053-.943Z"/><path fill-rule="evenodd" clip-rule="evenodd" d="M3.5 5a1 1 0 0 0 0 2h1.096l1.298 12.823c.073.73.135 1.334.224 1.826.092.513.227.98.488 1.414a4 4 0 0 0 1.72 1.554c.458.216.936.303 1.456.344.498.039 1.106.039 1.84.039h4.757c.733 0 1.34 0 1.84-.039.519-.04.997-.128 1.455-.344a4 4 0 0 0 1.72-1.554c.261-.434.396-.901.489-1.414.088-.492.15-1.097.223-1.826L23.404 7H24.5a1 1 0 1 0 0-2h-6.111a4.502 4.502 0 0 0-8.777 0H3.5Zm4.38 14.583c.078.778.132 1.304.206 1.71.07.394.148.596.234.738a2 2 0 0 0 .86.778c.15.07.359.127.758.158.41.032.94.033 1.722.033h4.68c.782 0 1.311 0 1.723-.033.399-.031.607-.087.758-.158.356-.169.656-.44.86-.778.085-.142.162-.344.233-.738.074-.406.128-.932.206-1.71L21.395 7H6.606L7.88 19.583ZM14 3.5A2.5 2.5 0 0 0 11.708 5h4.584A2.5 2.5 0 0 0 14 3.5Z"/>'),
  });

  const HELD_TEXT = Object.freeze({
    hold: 'Голосовое готово к отправке.',
    limit: 'Достигнут предел длительности. Запись остановлена.',
    size: 'Достигнут предел размера. Запись остановлена.',
    hidden: 'Запись остановлена: приложение ушло в фон.',
    track: 'Микрофон отключился. Записанное до этого сохранено.',
    error: 'Запись прервалась. Записанное до этого сохранено.',
    resend: 'Нужна новая отправка этого голосового.',
  });

  const clock = ms => { const s = Math.max(0, Math.floor(ms / 1000)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; };
  const spoken = ms => { const s = Math.max(0, Math.floor(ms / 1000)); return `${Math.floor(s / 60)} мин ${s % 60} с`; };
  const errorText = error => String(error?.message || error || 'неизвестная ошибка');
  const baseMime = mime => String(mime || '').split(';')[0].trim().toLowerCase();
  const formatFor = mime => FORMATS.find(format => baseMime(format) === baseMime(mime));
  const stopTracks = stream => { for (const track of stream?.getTracks() || []) track.stop(); };

  function newClientId() {
    return Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
  }
  async function toBase64(blob) {
    const bytes = new Uint8Array(await blob.arrayBuffer());
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(binary);
  }
  // Accepts {mime, bytes_b64}, {mime, bytes} or the bare bytes of a raw Tauri response.
  function toBlob(result, fallbackMime) {
    const format = formatFor(result?.mime || fallbackMime);
    if (!format) throw new Error('Формат голосового не поддерживается.');
    let data = result?.bytes ?? result?.bytes_b64 ?? result;
    if (typeof data === 'string') data = Uint8Array.from(atob(data), c => c.charCodeAt(0));
    else if (Array.isArray(data)) data = Uint8Array.from(data);
    const size = data?.byteLength;
    if (!size) throw new Error('Файл голосового пуст.');
    if (size > LIMITS.maxBytes) throw new Error('Файл голосового больше допустимого.');
    return new Blob([data], {type: format});
  }

  function mount(host) {
    const {state, invoke, currentChat, chatByKey, sync, toast, icon} = host;
    const $ = (selector, root = document) => root.querySelector(selector);
    const outbox = new Map();   // chat key -> the one unsent recording of that chat
    const notes = new Map();    // chat key -> explanation shown above the composer
    const progress = new Map(); // voice id -> {sent, total}
    let session = null;         // the one active recording
    let player = null;          // the one loaded audio file
    let focusedVoice = null;
    let unlisten = null;
    let closed = false;

    // ---- small DOM helpers. The setters do nothing when nothing changes:
    // otherwise the MutationObserver below would call refresh() forever.
    function element(tag, className, text) {
      const el = document.createElement(tag);
      if (className) el.className = className;
      if (text !== undefined) el.textContent = text;
      return el;
    }
    function control(action, label, graphic, className = '') {
      const el = element('button', `voice-button ${className}`.trim());
      el.type = 'button';
      el.dataset.voiceAction = action;
      el.setAttribute('aria-label', label);
      el.setAttribute('title', label);
      el.innerHTML = graphic;
      return el;
    }
    const setText = (el, text) => { if (el.textContent !== text) el.textContent = text; };
    const setAttr = (el, name, value) => { if (el.getAttribute(name) !== value) el.setAttribute(name, value); };
    const setDisabled = (el, value) => { if (el.disabled !== value) el.disabled = value; };

    const stylesheet = element('link');
    stylesheet.rel = 'stylesheet';
    stylesheet.href = 'voice.css';
    document.head.append(stylesheet);
    const announcer = element('div', 'sr-only');
    announcer.setAttribute('role', 'status');
    const strip = element('section', 'voice-strip');
    strip.setAttribute('aria-label', 'Идёт запись голосового');
    strip.hidden = true;
    document.body.append(announcer, strip);

    // ---- where things are on screen
    function visibleKey() {
      return $('#composer') && ($('#app').clientWidth > 760 || state.detail) ? state.selected : null;
    }
    function focusIn(key, selector) {
      if (visibleKey() === key) $(selector)?.focus({preventScroll: true});
    }
    function setNote(key, text) {
      if (text) notes.set(key, text); else notes.delete(key);
    }
    const snapshot = chat => ({key: chat.key, id: chat.id, group: !!chat.group, name: chat.name});

    // ---- recording
    function supportProblem() {
      if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
        const advice = {windows: ' Обновите компонент Microsoft Edge WebView2 и перезапустите ME55.', android: ' Обновите «Android System WebView» и перезапустите ME55.'}[state.status?.platform] || '';
        return 'Запись голоса недоступна на этом устройстве.' + advice;
      }
      return FORMATS.some(format => MediaRecorder.isTypeSupported(format)) ? '' : 'Запись голоса недоступна: устройство не поддерживает формат Opus.';
    }
    function microphoneProblem(error) {
      if (error?.name === 'NotAllowedError' || error?.name === 'SecurityError') {
        const path = {
          windows: 'Параметры Windows → Конфиденциальность и защита → Микрофон → доступ для классических приложений',
          android: 'Настройки Android → Приложения → ME55 → Разрешения → Микрофон',
        }[state.status?.platform] || 'настройки системы → разрешения приложения → Микрофон';
        return `Нет доступа к микрофону. Разрешите его и попробуйте снова: ${path}.`;
      }
      if (error?.name === 'NotFoundError') return 'Микрофон не найден. Подключите его и попробуйте снова.';
      if (error?.name === 'NotReadableError') return 'Микрофон занят другой программой. Закройте её и попробуйте снова.';
      return 'Не удалось включить микрофон. ' + errorText(error);
    }
    async function start() {
      const chat = currentChat();
      if (!chat) return;
      if (session) { toast(`Уже идёт запись для «${session.chat.name}».`); return; }
      if (outbox.has(chat.key)) { toast('Сначала отправьте или удалите готовую запись.'); return; }
      const problem = supportProblem();
      setNote(chat.key, problem);
      if (problem) { refresh(); return; }
      releasePlayer();
      const current = session = {chat: snapshot(chat), phase: 'requesting', chunks: [], bytes: 0, elapsed: 0};
      buildPanel(current);
      refresh();
      current.panel.focus({preventScroll: true});
      let stream;
      try {
        stream = await navigator.mediaDevices.getUserMedia({audio: {channelCount: 1, echoCancellation: true, noiseSuppression: true, autoGainControl: true}, video: false});
      } catch (error) {
        if (session === current) abandon(current, microphoneProblem(error));
        return;
      }
      if (session !== current) { stopTracks(stream); return; } // Cancelled while the system was asking.
      current.stream = stream;
      if (document.hidden) { abandon(current, 'Запись не началась: приложение ушло в фон. Попробуйте снова.'); return; }
      try {
        current.mime = FORMATS.find(format => MediaRecorder.isTypeSupported(format));
        const recorder = current.recorder = new MediaRecorder(stream, {mimeType: current.mime, audioBitsPerSecond: LIMITS.bitsPerSecond});
        recorder.ondataavailable = event => {
          if (!event.data?.size || session !== current) return;
          current.chunks.push(event.data);
          current.bytes += event.data.size;
          if (current.bytes >= LIMITS.maxBytes - LIMITS.sizeReserveBytes) stop(current, 'size');
        };
        // The recorder also stops by itself when its track ends.
        recorder.onstop = () => { current.elapsed ||= performance.now() - current.startedAt; finish(current, current.reason || 'track'); };
        recorder.onerror = () => stop(current, 'error');
        for (const track of stream.getAudioTracks()) track.addEventListener('ended', () => stop(current, 'track'));
        recorder.start(LIMITS.chunkMs);
      } catch (error) {
        abandon(current, 'Не удалось начать запись. ' + errorText(error));
        return;
      }
      current.startedAt = performance.now();
      current.phase = 'recording';
      current.ticker = setInterval(() => { if (session === current && current.phase === 'recording') paintPanel(current); }, 250);
      current.limitTimer = setTimeout(() => stop(current, 'limit'), LIMITS.maxDurationMs);
      announcer.textContent = 'Идёт запись';
      refresh();
      // Space on the focused button stops the recording.
      if (current.panel.contains(document.activeElement)) $('[data-voice-action=stop]', current.panel).focus({preventScroll: true});
    }
    function stop(current, reason) {
      if (session !== current || current.phase !== 'recording') return;
      current.phase = 'stopping';
      current.reason = reason;
      current.elapsed = performance.now() - current.startedAt;
      current.stopTimer = setTimeout(() => finish(current, reason), LIMITS.stopTimeoutMs);
      refresh();
      try { if (current.recorder.state !== 'inactive') current.recorder.stop(); } catch { finish(current, reason); }
    }
    // Every way out of a recording goes through here: microphone off, timers off.
    function shut(current) {
      clearInterval(current.ticker);
      clearTimeout(current.limitTimer);
      clearTimeout(current.stopTimer);
      if (current.recorder) {
        current.recorder.ondataavailable = current.recorder.onstop = current.recorder.onerror = null;
        try { if (current.recorder.state !== 'inactive') current.recorder.stop(); } catch { /* Already stopped. */ }
      }
      stopTracks(current.stream);
      current.hadFocus = current.panel.contains(document.activeElement);
      current.panel.remove();
      if (session === current) session = null;
    }
    function abandon(current, note) {
      shut(current);
      setNote(current.chat.key, note);
      if (note && visibleKey() !== current.chat.key) toast(note);
      refresh();
      if (current.hadFocus) focusIn(current.chat.key, '.voice-mic');
    }
    function cancel() {
      if (!session || session.phase === 'stopping') return;
      announcer.textContent = 'Запись удалена';
      abandon(session, '');
    }
    function finish(current, reason) {
      if (session !== current) return;
      const {key, name} = current.chat;
      const blob = new Blob(current.chunks, {type: current.mime});
      if (!blob.size) { abandon(current, 'В записи нет звука. Проверьте микрофон и попробуйте снова.'); return; }
      if (current.elapsed < LIMITS.minDurationMs) { abandon(current, 'Запись слишком короткая. Попробуйте снова.'); return; }
      if (blob.size > LIMITS.maxBytes) { abandon(current, 'Запись больше допустимого размера. Запишите короче.'); return; }
      shut(current);
      const item = {
        chat: current.chat, blob, mime: current.mime, clientId: newClientId(), state: 'held', error: '', progress: null,
        durationMs: Math.min(LIMITS.maxDurationMs, Math.round(current.elapsed)), reason,
      };
      outbox.set(key, item);
      if (reason === 'send') void send(item);
      else {
        announcer.textContent = HELD_TEXT[reason];
        if (visibleKey() !== key) toast(`${HELD_TEXT[reason]} Она ждёт в разговоре «${name}».`);
        refresh();
      }
      if (current.hadFocus) focusIn(key, reason === 'send' ? '.voice-mic' : '.voice-tray [data-voice-action=send-held]');
    }

    // ---- sending. The same clientId and the same bytes go out on every retry.
    const localId = item => 'local:' + item.clientId;
    async function send(item) {
      if (item.state === 'sending') return;
      item.state = 'sending';
      item.error = '';
      refresh();
      try {
        await invoke(COMMANDS.send, {
          chat: {kind: item.chat.group ? 'group' : 'direct', id: item.chat.id},
          client_id: item.clientId, bytes_b64: await toBase64(item.blob), mime: item.mime, duration_ms: item.durationMs,
        });
      } catch (error) {
        if (closed) return;
        item.state = 'failed';
        item.error = errorText(error);
        if (visibleKey() !== item.chat.key) toast(`Голосовое для «${item.chat.name}» не отправлено.`);
        refresh();
        return;
      }
      if (closed) return;
      outbox.delete(item.chat.key);
      announcer.textContent = 'Голосовое сохранено и поставлено в очередь';
      refresh();
      await sync();
    }
    function discard(item) {
      if (item.state === 'sending') return;
      outbox.delete(item.chat.key);
      refresh();
      focusIn(item.chat.key, '.voice-mic');
    }
    function onProgress(payload) {
      const sent = Number(payload?.sent_parts), total = Number(payload?.total_parts);
      if (!Number.isSafeInteger(sent) || !Number.isSafeInteger(total) || sent < 0 || total < 1 || sent > total) return;
      for (const item of outbox.values()) if (item.clientId === payload.client_id) item.progress = {sent, total};
      if (typeof payload.voice_id === 'string') {
        if (sent === total) progress.delete(payload.voice_id); else progress.set(payload.voice_id, {sent, total});
      }
      refresh();
    }
    // The text flow puts the original text back into the composer; this is its voice twin.
    async function prepareResend(historyId) {
      const chat = currentChat();
      const voice = voiceOf(state.histories.get(chat?.key)?.rows.find(m => String(m.id) === historyId && m.is_own));
      if (!voice) return;
      const busy = () => outbox.has(chat.key) || session?.chat.key === chat.key;
      if (busy()) { toast('Сначала отправьте или удалите готовую запись.'); return; }
      const blob = toBlob(await invoke(COMMANDS.load, {voice_id: voice.voice_id}), voice.mime);
      if (closed || busy()) return;
      outbox.set(chat.key, {
        chat: snapshot(chat), blob, mime: blob.type, clientId: newClientId(),
        state: 'held', error: '', progress: null, durationMs: voice.duration_ms, reason: 'resend',
      });
      refresh();
      focusIn(chat.key, '.voice-tray [data-voice-action=send-held]');
    }

    // ---- playback: at most one Audio element and one blob: URL exist.
    function unload(current) {
      const {audio, url} = current;
      current.audio = current.url = null;
      if (audio) { audio.pause(); audio.removeAttribute('src'); audio.load(); }
      if (url) URL.revokeObjectURL(url);
    }
    function releasePlayer() {
      const current = player;
      player = null;
      if (current) unload(current);
      paintPlayers();
    }
    function failPlayer(current, error) {
      if (player !== current) return;
      current.phase = 'error';
      unload(current);
      paintPlayers();
      toast('Не удалось воспроизвести. ' + errorText(error));
    }
    async function togglePlay(id, mime, load) {
      if (session) { toast('Сначала завершите запись.'); return; }
      const loaded = player?.id === id ? player : null;
      if (loaded?.phase === 'loading') return;
      if (loaded?.phase === 'playing') { loaded.phase = 'paused'; loaded.audio.pause(); paintPlayers(); return; }
      if (loaded?.phase === 'paused') { await resume(loaded); return; }
      releasePlayer();
      const current = player = {id, phase: 'loading', position: 0, audio: null, url: null};
      paintPlayers();
      try {
        const audio = new Audio();
        if (!formatFor(mime) || !audio.canPlayType(formatFor(mime))) throw new Error('Устройство не поддерживает этот формат.');
        const blob = await load();
        if (player !== current) return; // Another file was chosen meanwhile.
        current.audio = audio;
        current.url = URL.createObjectURL(blob);
        const on = (name, run) => audio.addEventListener(name, () => { if (player === current && current.audio) run(); });
        on('timeupdate', () => { current.position = audio.currentTime * 1000; paintPlayers(); });
        on('pause', () => { if (current.phase === 'playing' && !audio.ended) { current.phase = 'paused'; paintPlayers(); } });
        on('ended', releasePlayer);
        on('error', () => failPlayer(current, 'Файл повреждён или не поддерживается.'));
        audio.src = current.url;
        await resume(current);
      } catch (error) { failPlayer(current, error); }
    }
    async function resume(current) {
      current.phase = 'playing';
      paintPlayers();
      try { await current.audio.play(); }
      catch (error) { if (current.phase === 'playing') failPlayer(current, error); }
    }
    function buildPlayer(id, durationMs) {
      const root = element('div', 'voice-player');
      root.dataset.voiceId = id;
      root.dataset.durationMs = String(durationMs);
      const track = element('div', 'voice-track');
      track.setAttribute('role', 'progressbar');
      track.setAttribute('aria-label', 'Прогресс воспроизведения');
      track.setAttribute('aria-valuemin', '0');
      track.setAttribute('aria-valuemax', '100');
      track.append(element('i', 'voice-fill'));
      root.append(control('play', 'Воспроизвести', ICONS.play, 'voice-play'), track, element('span', 'voice-time'));
      return root;
    }
    function paintPlayers() {
      for (const root of document.querySelectorAll('.voice-player')) {
        const duration = Number(root.dataset.durationMs), current = player?.id === root.dataset.voiceId ? player : null;
        const phase = current?.phase || 'idle', position = Math.min(duration, current?.position || 0), playing = phase === 'playing';
        const play = $('.voice-play', root), track = $('.voice-track', root), fill = $('.voice-fill', root);
        const percent = duration ? Math.round(position / duration * 100) : 0, scale = `scaleX(${percent / 100})`;
        if (root.dataset.phase !== phase) { root.dataset.phase = phase; play.innerHTML = playing ? ICONS.pause : ICONS.play; }
        const label = playing ? 'Приостановить голосовое' : phase === 'loading' ? 'Голосовое загружается' : phase === 'error' ? 'Повторить воспроизведение' : `Воспроизвести голосовое, ${spoken(duration)}`;
        setAttr(play, 'aria-label', label);
        setAttr(play, 'title', label);
        setAttr(track, 'aria-valuenow', String(percent));
        setAttr(track, 'aria-valuetext', `${clock(position)} из ${clock(duration)}`);
        if (fill.style.transform !== scale) fill.style.transform = scale;
        setText($('.voice-time', root), phase === 'error' ? 'Ошибка' : playing || phase === 'paused' ? `${clock(position)} / ${clock(duration)}` : clock(duration));
      }
    }

    // ---- recording panel: one node that lives in the composer of the chat it
    // was started in, or in the strip on top while that chat is not on screen.
    function buildPanel(current) {
      const panel = current.panel = element('div', 'voice-panel');
      panel.tabIndex = -1;
      panel.setAttribute('role', 'group');
      panel.setAttribute('aria-label', `Запись голосового для «${current.chat.name}»`);
      const body = element('div', 'voice-panel-body'), timer = element('span', 'voice-timer'), dot = element('i', 'voice-dot');
      timer.setAttribute('role', 'timer');
      dot.setAttribute('aria-hidden', 'true');
      body.append(element('span', 'voice-target', `Для «${current.chat.name}»`), timer, element('span', 'voice-hint'));
      panel.append(control('cancel', 'Отменить запись', ICONS.trash, 'voice-danger'), dot, body,
        control('stop', 'Остановить запись', ICONS.stop), control('finish', 'Отправить голосовое', icon('send'), 'voice-primary'));
      let from = null, shift = 0;
      const move = value => {
        shift = value;
        panel.style.setProperty('--voice-swipe', `${value}px`);
        panel.classList.toggle('voice-swiping', value <= -LIMITS.swipeCancelPx);
      };
      panel.addEventListener('pointerdown', event => {
        if (event.target.closest('button') || event.isPrimary === false) return;
        from = event.clientX;
        panel.setPointerCapture?.(event.pointerId);
      });
      panel.addEventListener('pointermove', event => { if (from !== null) move(Math.max(-LIMITS.swipeCancelPx * 1.5, Math.min(0, event.clientX - from))); });
      panel.addEventListener('pointerup', () => {
        const passed = from !== null && shift <= -LIMITS.swipeCancelPx;
        from = null;
        move(0);
        if (passed && session === current) cancel();
      });
      panel.addEventListener('pointercancel', () => { from = null; move(0); });
    }
    function paintPanel(current) {
      const {panel, phase} = current, recording = phase === 'recording';
      const elapsed = recording ? Math.min(LIMITS.maxDurationMs, performance.now() - current.startedAt) : current.elapsed;
      const left = LIMITS.maxDurationMs - elapsed, ending = recording && left <= LIMITS.warnBeforeEndMs;
      setAttr(panel, 'data-phase', phase);
      panel.classList.toggle('voice-ending', ending);
      setText($('.voice-timer', panel), phase === 'requesting' ? 'Ждём микрофон…' : phase === 'stopping' ? 'Завершаем…' : `${clock(elapsed)} / ${clock(LIMITS.maxDurationMs)}`);
      setText($('.voice-hint', panel), phase === 'requesting' ? 'Разрешите доступ, если система спросит' : ending ? `Осталось ${clock(left)}` : 'Сдвиньте влево, чтобы отменить');
      setDisabled($('[data-voice-action=stop]', panel), !recording);
      setDisabled($('[data-voice-action=finish]', panel), !recording);
      setDisabled($('[data-voice-action=cancel]', panel), phase === 'stopping');
    }

    // ---- unsent recording and explanations above the composer
    function paintTray(key) {
      const area = $('.composer-area'), item = outbox.get(key), note = notes.get(key);
      let tray = $('.voice-tray', area);
      if (!item && !note) { tray?.remove(); return; }
      const signature = JSON.stringify([key, note, item && [item.clientId, item.state, item.error, item.progress]]);
      if (tray?.dataset.signature === signature) return;
      const focused = tray?.contains(document.activeElement) ? document.activeElement.dataset.voiceAction : null;
      if (!tray) { tray = element('div', 'voice-tray'); area.prepend(tray); }
      tray.dataset.signature = signature;
      const parts = [];
      if (note) {
        const row = element('div', 'voice-note'), text = element('p', '', note);
        text.setAttribute('role', 'alert');
        row.append(text, control('dismiss', 'Скрыть пояснение', icon('close')));
        parts.push(row);
      }
      if (item) {
        const failed = item.state === 'failed', sending = item.state === 'sending';
        const row = element('div', 'voice-item'), controls = element('div', 'voice-item-controls');
        const text = element('p', failed ? 'voice-item-text voice-failed' : 'voice-item-text', sending
          ? 'Отправляем голосовое…' + (item.progress ? ` Часть ${item.progress.sent} из ${item.progress.total}` : '')
          : (failed ? `Голосовое не отправлено. ${item.error}` : HELD_TEXT[item.reason] || HELD_TEXT.hold) + ' Запись хранится здесь до закрытия приложения.');
        text.setAttribute('role', failed ? 'alert' : 'status');
        controls.append(buildPlayer(localId(item), item.durationMs));
        if (!sending) controls.append(control('discard', 'Удалить запись', ICONS.trash, 'voice-danger'),
          control('send-held', failed ? 'Повторить отправку голосового' : 'Отправить голосовое', icon('send'), 'voice-primary'));
        row.append(text, controls);
        parts.push(row);
      }
      tray.replaceChildren(...parts);
      if (focused) $(`[data-voice-action=${focused}]`, tray)?.focus({preventScroll: true});
    }

    // ---- message bubbles. app.js renders the article and takes its status line
    // from the same DeliverySnapshot as text; only the bubble content changes here.
    function voiceOf(message) {
      const voice = message?.voice;
      return voice && typeof voice.voice_id === 'string' && voice.voice_id && Number.isFinite(voice.duration_ms) && voice.duration_ms >= 0 ? voice : null;
    }
    function decorateMessages(key) {
      const rows = state.histories.get(key)?.rows, wrap = $('#message-wrap');
      if (!rows || !wrap) return;
      const scroller = $('.conversation-scroll'), atBottom = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 100;
      let changed = false;
      for (const article of wrap.querySelectorAll('[data-message-id]')) {
        const message = rows.find(m => String(m.id) === article.dataset.messageId), voice = voiceOf(message);
        if (!voice) continue;
        if (!article.dataset.voice) {
          article.dataset.voice = 'true';
          const bubble = $('.bubble', article), node = buildPlayer(voice.voice_id, voice.duration_ms);
          bubble.classList.add('voice-bubble');
          if (voice.ready === false) $('.voice-play', node).disabled = true;
          bubble.replaceChildren(node);
          const resend = $('[data-action=prepare-resend]', article);
          if (resend) { delete resend.dataset.action; resend.dataset.voiceAction = 'resend'; resend.textContent = 'Вернуть запись для отправки'; }
          changed = true;
        }
        if (FINAL_DELIVERY.has(message.delivery?.state)) progress.delete(voice.voice_id);
        const sent = message.is_own && progress.get(voice.voice_id);
        const text = voice.ready === false ? 'Голосовое ещё загружается' : sent ? `Передано частей: ${sent.sent} из ${sent.total}` : '';
        let label = $('.voice-progress', article);
        if (!text) label?.remove();
        else { if (!label) { label = element('span', 'voice-progress'); $('.message-meta', article).append(label); } setText(label, text); }
      }
      if (!changed) return;
      if (atBottom) scroller.scrollTop = scroller.scrollHeight;
      // app.js rebuilds the whole list on every sync; keep keyboard focus on the player.
      if (focusedVoice && (!document.activeElement || document.activeElement === document.body)) {
        for (const root of wrap.querySelectorAll('.voice-player')) if (root.dataset.voiceId === focusedVoice) $('.voice-play', root).focus({preventScroll: true});
      }
    }

    function dropMissingChats() {
      if (state.booting || state.error) return;
      for (const [key, item] of outbox) if (item.state !== 'sending' && !chatByKey(key)) outbox.delete(key);
      if (session && !chatByKey(session.chat.key)) {
        const current = session;
        abandon(current, '');
        toast(`Разговора «${current.chat.name}» больше нет. Запись удалена.`);
      }
    }
    function refresh() {
      if (closed) return;
      dropMissingChats();
      const form = $('#composer'), key = visibleKey(), inComposer = !!session && session.chat.key === key;
      if (form) {
        if (!$('.voice-mic', form)) form.append(control('start', 'Записать голосовое', ICONS.mic, 'voice-mic'));
        form.classList.toggle('voice-empty', !$('#message-input', form).value.trim() && !state.pending.has(state.selected));
        form.classList.toggle('voice-active', inComposer);
        paintTray(state.selected);
        decorateMessages(state.selected);
      }
      if (session) {
        const home = inComposer ? form : strip;
        if (session.panel.parentNode !== home) home.append(session.panel);
        paintPanel(session);
      }
      const hidden = !session || inComposer;
      if (strip.hidden !== hidden) strip.hidden = hidden;
      // A voice whose controls are gone (other chat, deleted, expired) must not keep playing.
      if (player && (!key || ![...document.querySelectorAll('.voice-player')].some(root => root.dataset.voiceId === player.id))) releasePlayer();
      else paintPlayers();
    }

    function play(id) {
      const item = outbox.get(state.selected);
      if (item && id === localId(item)) return togglePlay(id, item.mime, async () => item.blob);
      const voice = state.histories.get(state.selected)?.rows.map(voiceOf).find(v => v?.voice_id === id);
      return voice && togglePlay(id, voice.mime, async () => toBlob(await invoke(COMMANDS.load, {voice_id: id}), voice.mime));
    }
    const actions = {
      start, cancel,
      stop: () => session && stop(session, 'hold'),
      finish: () => session && stop(session, 'send'),
      'send-held': (el, item) => item && send(item),
      discard: (el, item) => item && discard(item),
      dismiss: () => { setNote(state.selected, ''); refresh(); focusIn(state.selected, '.voice-mic'); },
      resend: el => prepareResend(el.dataset.historyId),
      play: el => play(el.closest('.voice-player').dataset.voiceId),
    };
    document.addEventListener('click', event => {
      const el = event.target.closest('[data-voice-action]');
      if (!el || el.disabled) return;
      Promise.resolve(actions[el.dataset.voiceAction]?.(el, outbox.get(state.selected))).catch(error => toast(errorText(error)));
    });
    document.addEventListener('input', event => { if (event.target.id === 'message-input') refresh(); });
    document.addEventListener('focusin', event => { focusedVoice = event.target.closest('#message-wrap .voice-player')?.dataset.voiceId || null; });
    document.addEventListener('pointerdown', () => { focusedVoice = null; });
    document.addEventListener('visibilitychange', () => { if (document.hidden && session) stop(session, 'hidden'); });
    window.addEventListener('resize', refresh);

    const observer = new MutationObserver(refresh);
    observer.observe($('#app'), {childList: true, subtree: true, attributes: true, attributeFilter: ['class']});
    window.addEventListener('pagehide', () => {
      closed = true;
      observer.disconnect();
      if (session) shut(session);
      releasePlayer();
      outbox.clear();
      unlisten?.();
    });
    Promise.resolve(window.__TAURI__?.event?.listen?.(PROGRESS_EVENT, event => onProgress(event.payload)))
      .then(off => { if (closed) off?.(); else unlisten = off; })
      .catch(() => { /* Sending works without progress events. */ });
    refresh();
  }

  window.ME55Voice = Object.freeze({mount, LIMITS, FORMATS});
})();
