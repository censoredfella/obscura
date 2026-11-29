// Audio- en videogesprekken (WebRTC, DTLS-SRTP) tussen twee toestellen.
//
// Signalering loopt via de relay (/signal) en elk signaal is ondertekend met de
// identiteit van de afzender. Daardoor is de SDP — inclusief de DTLS-
// vingerafdrukken van beide kanten — end-to-end geauthenticeerd: de relay kan
// zich er niet tussen zetten zonder dat de handtekening klopt. Het geluid en
// beeld gaan versleuteld via DTLS-SRTP.
// ICE-servers (STUN + TURN) komen van /turn, zodat bellen ook tussen
// verschillende netwerken werkt.
(function () {
  let pc = null;
  let localStream = null;
  let currentPeer = null;
  let pending = null; // inkomend aanbod dat wacht op accepteren
  let ringing = null;
  let muted = false;
  let camOn = true;
  let wantVideo = false;
  let isCaller = false;
  let iceRestarted = false;
  let seen = new Set();
  let timer = null;
  let callTimeout = null;
  let secsTimer = null;
  let startedAt = 0;
  // Kandidaten die aankomen voordat de remote description er is, bewaren we:
  // addIceCandidate faalt anders en het gesprek komt niet op gang.
  const iceQueue = [];

  const rv = () => document.getElementById("remoteVid");
  const lv = () => document.getElementById("localVid");

  async function flushIce() {
    while (iceQueue.length) {
      const item = iceQueue.shift();
      if (!pc || item.from !== currentPeer) continue;
      try { await pc.addIceCandidate(item.candidate); } catch (_) {}
    }
  }

  const A = () => window.ObscuraApp;
  const setStatus = (t) => {
    const el = document.getElementById("callStatus");
    if (el) el.textContent = t;
  };

  // ---------- scherm ----------
  // Video is een laag over het hele scherm; bij een audiogesprek blijft het
  // avatar-scherm staan. Het remote-element speelt altijd (ook verborgen), want
  // daar komt het geluid vandaan.
  function prepareCallUI(video) {
    const screen = document.getElementById("call");
    if (!screen) return;
    screen.classList.toggle("video", !!video);
    document.getElementById("callAv")?.classList.toggle("hidden", !!video);
    document.getElementById("camBtn")?.classList.toggle("hidden", !video);
    rv()?.classList.toggle("hidden", !video);
    lv()?.classList.toggle("hidden", !video);
    if (!video) {
      const l = lv();
      if (l) l.srcObject = null;
    }
  }

  function attachLocal() {
    const l = lv();
    if (!l || !localStream) return;
    l.srcObject = localStream;
    l.play?.().catch(() => {});
  }

  function secs(n) {
    const m = Math.floor(n / 60);
    const s = n % 60;
    return m + ":" + String(s).padStart(2, "0");
  }
  function startSecs() {
    stopSecs();
    startedAt = Date.now();
    const el = document.getElementById("callSecs");
    if (el) el.textContent = "0:00";
    secsTimer = setInterval(() => {
      if (el) el.textContent = secs(Math.floor((Date.now() - startedAt) / 1000));
    }, 1000);
  }
  function stopSecs() {
    clearInterval(secsTimer);
    secsTimer = null;
    const el = document.getElementById("callSecs");
    if (el) el.textContent = "";
  }

  // ICE-servers, en of er een echte TURN is. Zonder TURN kan relay-only niet en
  // dan is je IP-adres zichtbaar voor de ander — dat zeggen we dan eerlijk.
  async function turnInfo() {
    try {
      const res = await fetch("/turn");
      if (!res.ok) return { servers: [], own: false };
      const j = await res.json();
      const servers = (j.urls || []).map((urls) => ({ urls, username: j.username, credential: j.credential }));
      return { servers, own: j.own === true };
    } catch (_) {
      return { servers: [], own: false };
    }
  }

  async function send(payload, to) {
    const peer = to || currentPeer;
    if (!peer || !A()?.code) return;
    try {
      // De relay bewaart één ondoorzichtige string per signaal (`data`); afzender,
      // payload en handtekening zitten daarin. Zonder deze wrapping antwoordt
      // /signal met 400 en komt er nooit een aanbod aan — bellen werkt dan niet.
      const data = JSON.stringify({ from: A().code, payload, sig: A().signSignal(payload) });
      const isHello = payload?.t === "hello";
      const isOffer = payload?.t === "offer";
      // `call`/`push` laten de relay een melding sturen, zodat de telefoon ook
      // overgaat (of het verzoek toont) als de app dicht is. Een verzoek mag
      // dagen blijven liggen; belsignalen leven kort.
      const res = await A().api("/signal", {
        to: peer,
        data,
        call: isOffer && payload.restart !== true,
        push: isHello,
        ttlMs: isHello ? 7 * 24 * 3600 * 1000 : undefined,
      });
      if (res.status === 404 && isOffer) return setStatus("de ander is niet bereikbaar (app nog nooit geopend)");
      // Een ICE-restart is geen nieuw gesprek: die mag niet opnieuw overgaan.

      if (!res.ok && payload?.t !== "ice" && !isHello) setStatus("signaal mislukt (" + res.status + ")");
    } catch (_) {}
  }

  const AUDIO = { echoCancellation: true, noiseSuppression: true, autoGainControl: true };
  const reason = (e) => (e?.name ? e.name + ": " + e.message : String(e?.message || e || "onbekende fout"));

  // iOS wijst een combinatie van constraints soms af terwijl camera en microfoon
  // best mogen. Daarom een paar pogingen, van specifiek naar ruim; de laatste
  // fout is de fout die we melden.
  async function acquireMedia(video) {
    if (!navigator.mediaDevices?.getUserMedia) {
      throw new Error("geen camera/microfoon-toegang in deze browser — open Obscura vanaf het beginscherm via https");
    }
    if (!video) return navigator.mediaDevices.getUserMedia({ audio: AUDIO });
    let last = null;
    for (const c of [
      { audio: AUDIO, video: { facingMode: "user" } },
      { audio: AUDIO, video: true },
      { audio: true, video: true },
    ]) {
      try { return await navigator.mediaDevices.getUserMedia(c); }
      catch (e) { last = e; }
    }
    throw last;
  }

  function cameraHint(e) {
    if (e?.name === "NotAllowedError" || e?.name === "SecurityError")
      return "Camera niet toegestaan — zet hem aan bij iOS → Instellingen → Obscura";
    if (e?.name === "NotFoundError" || e?.name === "OverconstrainedError") return "Geen camera gevonden";
    if (e?.name === "NotReadableError") return "Camera is bezet door een andere app";
    return "Camera lukte niet (" + reason(e) + ")";
  }

  async function ensurePC(video) {
    if (pc) return pc;
    wantVideo = !!video;
    // Eerst microfoon en camera: iOS/Safari geeft die toestemming alleen direct
    // na de tik, en een netwerk-await daarvoor kan die gelegenheid laten verlopen.
    try {
      localStream = await acquireMedia(wantVideo);
    } catch (e) {
      if (wantVideo) {
        // Wel videobellen, maar geen camera: dan alleen geluid — en dat zeggen.
        try {
          localStream = await navigator.mediaDevices.getUserMedia({ audio: AUDIO });
          wantVideo = false;
          prepareCallUI(false);
          A()?.toast?.(cameraHint(e) + " — door als gesprek met alleen geluid");
        } catch (e2) {
          setStatus("geen microfoon: " + reason(e2));
          throw e2;
        }
      } else {
        setStatus("geen microfoon: " + reason(e));
        throw e;
      }
    }
    const turn = await turnInfo();
    pc = new RTCPeerConnection({
      iceServers: turn.servers.length
        ? turn.servers
        : [{ urls: "stun:stun.l.google.com:19302" }, { urls: "stun:stun.cloudflare.com:3478" }],
      // Relay-only alleen met een eigen TURN. Met de publieke terugval zou dit
      // elke verbinding blokkeren zodra die relay niet meewerkt — ook tussen twee
      // telefoons op dezelfde wifi.
      iceTransportPolicy: turn.own ? "relay" : "all",
    });
    if (!turn.own) setStatus("verbinden… (je IP-adres is zichtbaar voor de ander)");
    localStream.getTracks().forEach((t) => pc.addTrack(t, localStream));
    attachLocal();
    pc.onicecandidate = (e) => { if (e.candidate) send({ t: "ice", candidate: e.candidate }); };
    pc.ontrack = (e) => {
      const remote = rv();
      if (!remote) return;
      // Een video-element met playsinline laat iOS het gesprek via de
      // luidspreker afspelen; een audio-element kiest vaak de oortelefoon.
      if (remote.srcObject !== e.streams[0]) remote.srcObject = e.streams[0];
      remote.play().catch(() => {});
      if (e.track?.kind === "video") {
        prepareCallUI(true);
        remote.classList.remove("hidden");
      }
    };
    pc.onconnectionstatechange = () => {
      if (!pc) return;
      const state = pc.connectionState;
      if (state === "connected") {
        setStatus("🔒 verbonden (DTLS-SRTP)");
        clearTimeout(callTimeout);
        stopRing();
        startSecs();
        rv()?.play?.().catch(() => {});
      } else if (state === "failed") {
        // Eén automatische ICE-restart: vaak lukt de tweede poging wel.
        if (isCaller && !iceRestarted) {
          iceRestarted = true;
          setStatus("verbinding mislukt — opnieuw proberen…");
          void restartIce();
        } else setStatus("verbinding mislukt — probeer opnieuw");
      } else if (state === "disconnected") setStatus("verbinding weg");
    };
    return pc;
  }

  async function restartIce() {
    if (!pc || !isCaller) return;
    try {
      const offer = await pc.createOffer({ iceRestart: true, offerToReceiveAudio: true, offerToReceiveVideo: wantVideo });
      await pc.setLocalDescription(offer);
      await send({ t: "offer", sdp: pc.localDescription, video: wantVideo, restart: true });
    } catch (_) {}
  }

  // De ander laten weten dat er geen beeld komt, zodat die geen zwart scherm
  // toont maar gewoon de avatar met "alleen geluid".
  function videoOff() {
    if (!wantVideo) void send({ t: "video-off" });
  }

  function ringtone() {
    stopRing();
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      const beep = () => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.frequency.value = 880;
        gain.gain.value = 0.05;
        osc.connect(gain).connect(ctx.destination);
        osc.start();
        osc.stop(ctx.currentTime + 0.25);
      };
      beep();
      ringing = setInterval(beep, 1200);
      ringing.ctx = ctx;
      navigator.vibrate?.([300, 200, 300]);
    } catch (_) {}
  }
  function stopRing() {
    if (ringing) {
      clearInterval(ringing);
      try { ringing.ctx?.close(); } catch (_) {}
      ringing = null;
    }
  }

  function showIncoming(from, video) {
    const name = document.getElementById("incomingName");
    if (name) name.textContent = A().name(from);
    const kind = document.getElementById("incomingKind");
    if (kind) kind.textContent = video ? "Inkomend videogesprek · 🔒 DTLS-SRTP" : "Inkomend gesprek · 🔒 DTLS-SRTP";
    const accept = document.getElementById("acceptBtn");
    if (accept) accept.textContent = video ? "📹" : "📞";
    document.getElementById("incomingEnded")?.classList.add("hidden");
    accept?.classList.remove("hidden");
    // Als eigen scherm, niet als overlay: de opneemknop is dan altijd in beeld.
    A()?.show?.("incoming");
    ringtone();
    if (window.ObscuraApp?.toast) A().toast((video ? "Inkomend videogesprek van " : "Inkomend gesprek van ") + A().name(from));
  }

  function showEnded(reason) {
    const ended = document.getElementById("incomingEnded");
    if (ended) {
      ended.textContent = reason;
      ended.classList.remove("hidden");
    }
    document.getElementById("acceptBtn")?.classList.add("hidden");
    stopRing();
    A()?.show?.("incoming");
  }

  async function handle(from, m) {
    if (m.t === "offer") {
      if (currentPeer === from && pc) {
        // Heronderhandeling (ICE-restart): antwoorden, niet opnieuw rinkelen.
        await pc.setRemoteDescription(m.sdp);
        await flushIce();
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        await send({ t: "answer", sdp: pc.localDescription });
        return;
      }
      pending = { from, sdp: m.sdp, video: m.video === true };
      showIncoming(from, pending.video);
      return;
    }
    if (m.t === "video-off") {
      // Nog niet opgenomen: meteen als audiogesprek klaarzetten.
      if (pending && pending.from === from) pending.video = false;
      if (from === currentPeer) {
        wantVideo = false;
        prepareCallUI(false);
        setStatus("alleen geluid — de camera van de ander is niet beschikbaar");
      }
      return;
    }
    if (m.t === "answer" && pc && currentPeer === from) {
      await pc.setRemoteDescription(m.sdp);
      setStatus("🔒 verbinden…");
      await flushIce();
      return;
    }
    if (m.t === "ice" && m.candidate) {
      if (pc && currentPeer === from) {
        try { await pc.addIceCandidate(m.candidate); } catch (_) {}
      } else {
        iceQueue.push({ from, candidate: m.candidate });
      }
      return;
    }
    if (m.t === "bye") {
      // De beller hangt op terwijl het hier nog rinkelt: laat dat zien in
      // plaats van het scherm stil te laten verdwijnen.
      if (pending && pending.from === from) {
        pending = null;
        showEnded("Oproep beëindigd — de beller hing op.");
        return;
      }
      if (from === currentPeer) end(false);
      return;
    }
  }

  async function pollSignals() {
    if (!A()?.access) return;
    try {
      const res = await A().api("/signal");
      if (!res.ok) return;
      const { signals } = await res.json();
      for (const s of signals || []) {
        if (seen.has(s.id)) continue;
        seen.add(s.id);
        let msg;
        try { msg = JSON.parse(s.data); } catch (_) { continue; }
        const { from, payload, sig } = msg || {};
        if (!from) continue;
        if (!A().isContact(from)) {
          // Nog geen contact: een verzoek mag alsnog binnenkomen, zodat je het
          // kunt accepteren. Daarmee werkt toevoegen met één QR.
          if (payload?.t === "hello") A().incomingHello?.(from, payload, sig);
          else if (payload?.t === "offer") A().toast?.("Iemand buiten je contacten belt — voeg diegene eerst toe");
          continue;
        }
        if (!A().verifySignal(from, payload, sig)) {
          A().toast?.("Signaal van " + A().name(from) + " klopt niet — genegeerd");
          continue; // caller-id niet te vervalsen
        }
        await handle(from, payload);
      }
    } catch (_) {}
  }

  function end(sendBye = true) {
    if (sendBye && currentPeer) send({ t: "bye" });
    clearTimeout(callTimeout);
    stopSecs();
    try { if (pc) pc.close(); } catch (_) {}
    pc = null;
    try { localStream?.getTracks().forEach((t) => t.stop()); } catch (_) {}
    localStream = null;
    muted = false;
    camOn = true;
    wantVideo = false;
    isCaller = false;
    iceRestarted = false;
    pending = null;
    currentPeer = null;
    iceQueue.length = 0;
    for (const el of [rv(), lv()]) {
      if (!el) continue;
      try { el.srcObject = null; } catch (_) {}
    }
    prepareCallUI(false);
    stopRing();
    setStatus("🔒 ended");
    A()?.show?.("chats");
  }

  window.ObscuraCall = {
    // Zet het bel-scherm klaar (video of alleen geluid) voordat het start.
    ui(video) {
      prepareCallUI(!!video);
    },
    async start(code, video) {
      if (!A()?.isContact(code)) return A()?.toast?.("Onbekend contact");
      currentPeer = code;
      isCaller = true;
      iceRestarted = false;
      wantVideo = !!video;
      setStatus("bellen…");
      try {
        await ensurePC(wantVideo);
        const offer = await pc.createOffer({ offerToReceiveAudio: true, offerToReceiveVideo: wantVideo });
        await pc.setLocalDescription(offer);
        await send({ t: "offer", sdp: pc.localDescription, video: wantVideo });
        if (video && !wantVideo) await send({ t: "video-off" });
        callTimeout = setTimeout(() => {
          if (pc && pc.connectionState !== "connected") {
            setStatus("geen antwoord");
            end(true);
          }
        }, 60000);
      } catch (e) {
        const msg = (video ? "videobellen" : "bellen") + " mislukt: " + reason(e);
        setStatus(msg);
        A()?.toast?.(msg);
      }
    },
    async accept() {
      if (!pending) return;
      const { from, sdp, video } = pending;
      currentPeer = from;
      isCaller = false;
      iceRestarted = false;
      pending = null;
      stopRing();
      prepareCallUI(!!video);
      const name = document.getElementById("callName");
      if (name) name.textContent = A().name(from);
      A()?.show?.("call");
      try {
        await ensurePC(!!video);
        await pc.setRemoteDescription(sdp);
        await flushIce();
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        await send({ t: "answer", sdp: pc.localDescription });
        if (video && !wantVideo) await send({ t: "video-off" });
        setStatus("🔒 verbinden…");
      } catch (e) {
        setStatus("aannemen mislukt: " + reason(e));
        A()?.toast?.("Aannemen mislukt: " + reason(e));
      }
    },
    decline() {
      const from = pending?.from;
      pending = null;
      stopRing();
      if (from) send({ t: "bye" }, from);
      currentPeer = null;
      A()?.show?.("chats");
    },
    stop() {
      end(true);
    },
    // Nodig na een gespreksmelding: meteen kijken of er een aanbod klaarstaat.
    poll() {
      void pollSignals();
    },
    // Laat de ander weten dat je hem hebt toegevoegd (die accepteert het).
    request(code) {
      if (code) void send({ t: "hello" }, code);
    },
    toggleMute() {
      muted = !muted;
      localStream?.getAudioTracks().forEach((t) => (t.enabled = !muted));
      return muted;
    },
    // Camera aan/uit tijdens een videogesprek (track blijft bestaan).
    toggleCamera() {
      const track = localStream?.getVideoTracks()[0];
      if (!track) return null;
      camOn = !camOn;
      track.enabled = camOn;
      lv()?.classList.toggle("hidden", !camOn || !wantVideo);
      return camOn;
    },
  };

  clearInterval(timer);
  timer = setInterval(pollSignals, 2500);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) pollSignals(); });
  setTimeout(pollSignals, 1200);
})();
