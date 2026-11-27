import { Capacitor } from "@capacitor/core";
import { Network } from "@capacitor/network";

export function subscribeNetworkStatus(onChange: (online: boolean) => void): () => void {
  const handleOnline = () => onChange(true);
  const handleOffline = () => onChange(false);

  window.addEventListener("online", handleOnline);
  window.addEventListener("offline", handleOffline);

  let capHandle: { remove: () => Promise<void> } | null = null;
  if (Capacitor.isNativePlatform() && Capacitor.isPluginAvailable("Network")) {
    Network.getStatus()
      .then((status) => onChange(status.connected))
      .catch(() => {});
    Network.addListener("networkStatusChange", (status) => {
      onChange(status.connected);
    })
      .then((handle) => {
        capHandle = handle;
      })
      .catch(() => {});
  }

  return () => {
    window.removeEventListener("online", handleOnline);
    window.removeEventListener("offline", handleOffline);
    if (capHandle) {
      void capHandle.remove();
    }
  };
}
