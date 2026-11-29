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
      if (!res.ok) return { servers: [], hasTurn: false };
      const j = await res.json();
      const servers = (j.urls || []).map((urls) => ({ urls, username: j.username, credential: j.credential }));
      return { servers, hasTurn: servers.some((s) => /^turns?:/i.test(String(s.urls))) };
    } catch (_) {
      return { servers: [], hasTurn: false };
    }
  }

  async function send(payload, to) {
    const peer = to || currentPeer;
    if (!peer || !A()?.code) return;
    try {
      await A().api("/signal", { to: peer, from: A().code, payload, sig: A().signSignal(payload) });
    } catch (_) {}
  }

  async function ensurePC() {
    if (pc) return pc;
    const turn = await turnInfo();
    pc = new RTCPeerConnection({
      iceServers: turn.servers.length ? turn.servers : [{ urls: "stun:stun.l.google.com:19302" }],
      // Alleen relay-kandidaten: de ander ziet je IP-adres dan niet.
      iceTransportPolicy: turn.hasTurn ? "relay" : "all",
    });
    if (!turn.hasTurn) setStatus("let op: geen TURN — je IP is zichtbaar voor de ander");
    try {
      localStream = await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
      });
    } catch (e) {
      setStatus("geen microfoon: " + e.message);
      throw e;
    }
    localStream.getTracks().forEach((t) => pc.addTrack(t, localStream));
    pc.onicecandidate = (e) => { if (e.candidate) send({ t: "ice", candidate: e.candidate }); };
    pc.ontrack = (e) => {
      const audio = new Audio();
      audio.srcObject = e.streams[0];
      audio.autoplay = true;
      audio.play().catch(() => {});
    };
    pc.onconnectionstatechange = () => {
      if (!pc) return;
      const state = pc.connectionState;
      if (state === "connected") {
        setStatus("🔒 verbonden (DTLS-SRTP)");
        clearTimeout(callTimeout);
        stopRing();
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
    document.getElementById("incoming")?.classList.add("hidden");
  }

  function showIncoming(from) {
    const overlay = document.getElementById("incoming");
    const name = document.getElementById("incomingName");
    if (name) name.textContent = A().name(from);
    overlay?.classList.remove("hidden");
    ringtone();
    if (window.ObscuraApp?.toast) A().toast("Inkomend gesprek van " + A().name(from));
  }

  async function handle(from, m) {
    if (m.t === "offer") {
      if (currentPeer === from && pc) {
        await pc.setRemoteDescription(m.sdp);
        return;
      }
      pending = { from, sdp: m.sdp };
      showIncoming(from);
      return;
    }
    if (m.t === "answer" && pc && currentPeer === from) {
      await pc.setRemoteDescription(m.sdp);
      setStatus("🔒 verbinden…");
      return;
    }
    if (m.t === "ice" && pc && currentPeer === from && m.candidate) {
      try { await pc.addIceCandidate(m.candidate); } catch (_) {}
      return;
    }
    if (m.t === "bye" && from === currentPeer) {
      end(false);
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
        if (!from || !A().isContact(from)) continue;
        if (!A().verifySignal(from, payload, sig)) continue; // caller-id niet te vervalsen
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
        }, 45000);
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
    },
    stop() {
      end(true);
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
