// Real audio call (WebRTC, DTLS-SRTP) between two devices.
// Signalling rides the zero-knowledge relay (/signal). For two phones on
// different networks add a TURN server below; same-WiFi works with STUN/host.
(function () {
  // TURN credentials are fetched from the relay (/turn) so nothing is hardcoded.
  // The relay reads TURN_URL / TURN_USER / TURN_PASS from its environment.
  let TURN_URL = "", TURN_USER = "", TURN_PASS = "";

  const me = () => (window.ObscuraApp ? window.ObscuraApp.code : null);
  const peer = () => (window.ObscuraApp ? window.ObscuraApp.peer : null);
  const access = () => (window.ObscuraApp ? window.ObscuraApp.access : null);
  const setStatus = (t) => { const el = document.getElementById("callStatus"); if (el) el.textContent = t; };

  let pc = null, localStream = null;
  const seen = new Set();

  async function loadTurn() {
    if (TURN_URL) return;
    try {
      const r = await fetch("/turn");
      if (!r.ok) return;
      const j = await r.json();
      if (j.url) { TURN_URL = j.url; TURN_USER = j.user || ""; TURN_PASS = j.pass || ""; }
    } catch (_) {}
  }

  async function getAudio() {
    if (localStream) return localStream;
    localStream = await navigator.mediaDevices.getUserMedia({ audio: true });
    return localStream;
  }
  async function signal(obj) {
    if (!peer() || !access()) return;
    try {
      await fetch("/signal", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ accessKey: access(), toQueue: peer(), data: JSON.stringify(obj) }),
      });
    } catch (_) {}
  }
  async function ensurePC() {
    if (pc) return;
    await loadTurn();
    const ice = [{ urls: "stun:stun.l.google.com:19302" }];
    if (TURN_URL) ice.push({ urls: TURN_URL, username: TURN_USER, credential: TURN_PASS });
    pc = new RTCPeerConnection({ iceServers: ice });
    const stream = await getAudio();
    stream.getTracks().forEach((t) => pc.addTrack(t, stream));
    pc.onicecandidate = (e) => { if (e.candidate) signal({ t: "ice", candidate: e.candidate }); };
    pc.ontrack = (e) => { const a = new Audio(); a.srcObject = e.streams[0]; a.autoplay = true; a.play().catch(() => {}); };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === "connected") setStatus("🔒 connected (DTLS-SRTP)");
      else if (pc.connectionState === "failed") setStatus("connectie mislukt");
    };
  }

  window.ObscuraCall = {
    async start() {
      if (!me() || !peer()) { setStatus("geen peer"); return; }
      try {
        await ensurePC();
        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        await signal({ t: "offer", sdp: pc.localDescription });
        setStatus("calling…");
      } catch (e) { setStatus("mic: " + e.message); }
    },
    stop() {
      try { if (pc) { pc.close(); pc = null; } } catch (_) {}
      try { if (localStream) { localStream.getTracks().forEach((t) => t.stop()); localStream = null; } } catch (_) {}
      setStatus("🔒 ended");
    },
  };

  async function pollSignals() {
    if (!access()) return;
    try {
      const r = await fetch("/signal?accessKey=" + encodeURIComponent(access()));
      if (!r.ok) return;
      const { signals } = await r.json();
      for (const s of (signals || [])) {
        if (seen.has(s.id)) continue;
        seen.add(s.id);
        let m; try { m = JSON.parse(s.data); } catch (_) { continue; }
        try {
          if (m.t === "offer") {
            await ensurePC();
            await pc.setRemoteDescription(m.sdp);
            const ans = await pc.createAnswer();
            await pc.setLocalDescription(ans);
            await signal({ t: "answer", sdp: pc.localDescription });
            setStatus("🔒 connecting…");
          } else if (m.t === "answer" && pc) {
            await pc.setRemoteDescription(m.sdp);
          } else if (m.t === "ice" && pc && m.candidate) {
            await pc.addIceCandidate(m.candidate);
          }
        } catch (_) {}
      }
    } catch (_) {}
  }
  setInterval(pollSignals, 1500);
})();