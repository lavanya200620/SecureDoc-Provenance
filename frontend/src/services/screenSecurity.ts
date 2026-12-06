import { Capacitor, registerPlugin, type PluginListenerHandle } from "@capacitor/core";

interface ScreenSecurityPlugin {
  enableSecureScreen(): Promise<{
    enabled: boolean;
    platform?: string;
    captureDetectionSupported?: boolean;
  }>;
  disableSecureScreen(): Promise<{ enabled?: boolean }>;
  getStatus(): Promise<{ enabled: boolean; captureDetectionSupported: boolean }>;
  addListener(
    eventName: "screenCaptureDetected",
    listenerFunc: (event: { timestamp: number; message: string }) => void
  ): Promise<PluginListenerHandle>;
}

const ScreenSecurity = registerPlugin<ScreenSecurityPlugin>("ScreenSecurity");

export const screenSecurity = {
  isNativeAndroid(): boolean {
    return Capacitor.isNativePlatform() && Capacitor.getPlatform() === "android";
  },

  async enable(): Promise<{ enabled: boolean; captureDetectionSupported: boolean }> {
    if (!this.isNativeAndroid()) {
      return { enabled: false, captureDetectionSupported: false };
    }
    try {
      const res = await ScreenSecurity.enableSecureScreen();
      return {
        enabled: Boolean(res.enabled),
        captureDetectionSupported: Boolean(res.captureDetectionSupported),
      };
    } catch {
      return { enabled: false, captureDetectionSupported: false };
    }
  },

  async disable(): Promise<void> {
    if (!this.isNativeAndroid()) return;
    await ScreenSecurity.disableSecureScreen().catch(() => undefined);
  },

  async onScreenCaptureDetected(
    cb: (event: { timestamp: number; message: string }) => void
  ): Promise<() => void> {
    if (!this.isNativeAndroid()) {
      return () => undefined;
    }
    try {
      const handle = await ScreenSecurity.addListener("screenCaptureDetected", cb);
      return () => {
        void handle.remove();
      };
    } catch {
      return () => undefined;
    }
  },
};
