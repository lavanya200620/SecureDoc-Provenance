// Capacitor configuration for Android packaging (Phase 5).
// Uses the built React + TypeScript bundle from ../frontend/dist.
const config = {
  appId: "com.maritime.provenanceguard",
  appName: "Maritime ProvenanceGuard",
  webDir: "../frontend/dist",
  server: {
    androidScheme: "https",
  },
};

export default config;
