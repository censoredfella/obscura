// Audio-gesprek (WebRTC, DTLS-SRTP) tussen twee toestellen.
//
// Signalering loopt via de relay (/signal) en is ondertekend met de identiteit
// van de beller, zodat niemand zich als een contact kan voordoen. De relay ziet
// alleen SDP/ICE; het geluid gaat end-to-end versleuteld via DTLS-SRTP.
// ICE-servers (STUN + TURN) komen van /turn, zodat bellen ook tussen
// verschillende netwerken werkt.
(function () {
  let pc = null;
  let localStream = null;
  let currentPeer = null;
  let pending = null; // inkomend aanbod dat wacht op accepteren
  let ringing = null;
  let muted = false;
  let seen = new Set();
  let timer = null;
  let callTimeout = null;
  let remoteAudio = null;
  // Kandidaten die aankomen voordat de remote description er is, bewaren we:
  // addIceCandidate faalt anders en het gesprek komt niet op gang.
  const iceQueue = [];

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
      // `call`/`push` laten de relay een melding sturen, zodat de telefoon ook
      // overgaat (of het verzoek toont) als de app dicht is. Een verzoek mag
      // dagen blijven liggen; belsignalen leven kort.
      const res = await A().api("/signal", {
        to: peer,
        data,
        call: payload?.t === "offer",
        push: isHello,
        ttlMs: isHello ? 7 * 24 * 3600 * 1000 : undefined,
      });
      if (!res.ok && payload?.t !== "ice" && !isHello) setStatus("signaal mislukt (" + res.status + ")");
    } catch (_) {}
  }

  async function ensurePC() {
    if (pc) return pc;
    // Eerst de microfoon: iOS/Safari geeft die toestemming alleen direct na de
    // tik, en een netwerk-await daarvoor kan die gelegenheid laten verlopen.
    try {
      localStream = await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
      });
    } catch (e) {
      setStatus("geen microfoon: " + e.message);
      throw e;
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
    pc.onicecandidate = (e) => { if (e.candidate) send({ t: "ice", candidate: e.candidate }); };
    pc.ontrack = (e) => {
      if (!remoteAudio) {
        // Een video-element met playsinline laat iOS het gesprek via de
        // luidspreker afspelen; een audio-element kiest vaak de oortelefoon.
        remoteAudio = document.createElement("video");
        remoteAudio.autoplay = true;
        remoteAudio.setAttribute("playsinline", "");
        remoteAudio.playsInline = true;
        remoteAudio.style.display = "none";
        document.body.appendChild(remoteAudio);
      }
      remoteAudio.srcObject = e.streams[0];
      remoteAudio.play().catch(() => {});
    };
    pc.onconnectionstatechange = () => {
      if (!pc) return;
      const state = pc.connectionState;
      if (state === "connected") {
        setStatus("🔒 verbonden (DTLS-SRTP)");
        clearTimeout(callTimeout);
        stopRing();
        remoteAudio?.play?.().catch(() => {});
      } else if (state === "failed") setStatus("verbinding mislukt — probeer opnieuw");
      else if (state === "disconnected") setStatus("verbinding weg");
    };
    return pc;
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

  function showIncoming(from) {
    const name = document.getElementById("incomingName");
    if (name) name.textContent = A().name(from);
    document.getElementById("incomingEnded")?.classList.add("hidden");
    document.getElementById("acceptBtn")?.classList.remove("hidden");
    // Als eigen scherm, niet als overlay: de opneemknop is dan altijd in beeld.
    A()?.show?.("incoming");
    ringtone();
    if (window.ObscuraApp?.toast) A().toast("Inkomend gesprek van " + A().name(from));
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
        await pc.setRemoteDescription(m.sdp);
        await flushIce();
        return;
      }
      pending = { from, sdp: m.sdp };
      showIncoming(from);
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
    try { if (pc) pc.close(); } catch (_) {}
    pc = null;
    try { localStream?.getTracks().forEach((t) => t.stop()); } catch (_) {}
    localStream = null;
    muted = false;
    pending = null;
    currentPeer = null;
    iceQueue.length = 0;
    if (remoteAudio) { try { remoteAudio.srcObject = null; } catch (_) {} }
    stopRing();
    setStatus("🔒 ended");
    A()?.show?.("chats");
  }

  window.ObscuraCall = {
    async start(code) {
      if (!A()?.isContact(code)) return A()?.toast?.("Onbekend contact");
      currentPeer = code;
      setStatus("bellen…");
      try {
        await ensurePC();
        const offer = await pc.createOffer({ offerToReceiveAudio: true });
        await pc.setLocalDescription(offer);
        await send({ t: "offer", sdp: pc.localDescription });
        callTimeout = setTimeout(() => {
          if (pc && pc.connectionState !== "connected") {
            setStatus("geen antwoord");
            end(true);
          }
        }, 60000);
      } catch (e) {
        setStatus("bellen mislukt: " + e.message);
      }
    },
    async accept() {
      if (!pending) return;
      const { from, sdp } = pending;
      currentPeer = from;
      pending = null;
      stopRing();
      A()?.show?.("call");
      const name = document.getElementById("callName");
      if (name) name.textContent = A().name(from);
      try {
        await ensurePC();
        await pc.setRemoteDescription(sdp);
        await flushIce();
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        await send({ t: "answer", sdp: pc.localDescription });
        setStatus("🔒 verbinden…");
      } catch (e) {
        setStatus("aannemen mislukt: " + e.message);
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
  };

  clearInterval(timer);
  timer = setInterval(pollSignals, 2500);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) pollSignals(); });
  setTimeout(pollSignals, 1200);
})();
