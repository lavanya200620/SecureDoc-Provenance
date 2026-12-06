package com.maritime.provenanceguard;

import android.app.Activity;
import android.os.Build;
import android.view.WindowManager;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

@CapacitorPlugin(name = "ScreenSecurity")
public class ScreenSecurityPlugin extends Plugin {

    private boolean secureEnabled = false;
    private Object screenCaptureCallback = null;

    @PluginMethod
    public void enableSecureScreen(PluginCall call) {
        Activity activity = getActivity();
        if (activity == null) {
            call.reject("Activity unavailable.");
            return;
        }
        activity.runOnUiThread(() -> {
            activity.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            secureEnabled = true;
            registerCaptureCallback(activity);
            JSObject ret = new JSObject();
            ret.put("enabled", true);
            ret.put("platform", "android");
            ret.put("captureDetectionSupported", Build.VERSION.SDK_INT >= 34);
            call.resolve(ret);
        });
    }

    @PluginMethod
    public void disableSecureScreen(PluginCall call) {
        Activity activity = getActivity();
        if (activity == null) {
            call.resolve();
            return;
        }
        activity.runOnUiThread(() -> {
            activity.getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
            secureEnabled = false;
            unregisterCaptureCallback(activity);
            JSObject ret = new JSObject();
            ret.put("enabled", false);
            call.resolve(ret);
        });
    }

    @PluginMethod
    public void getStatus(PluginCall call) {
        JSObject ret = new JSObject();
        ret.put("enabled", secureEnabled);
        ret.put("captureDetectionSupported", Build.VERSION.SDK_INT >= 34);
        call.resolve(ret);
    }

    private void registerCaptureCallback(Activity activity) {
        if (Build.VERSION.SDK_INT >= 34 && screenCaptureCallback == null) {
            Activity.ScreenCaptureCallback cb = () -> {
                JSObject evt = new JSObject();
                evt.put("timestamp", System.currentTimeMillis());
                evt.put("message", "Screen capture attempt detected while viewing a protected document.");
                notifyListeners("screenCaptureDetected", evt);
            };
            try {
                activity.registerScreenCaptureCallback(activity.getMainExecutor(), cb);
                screenCaptureCallback = cb;
            } catch (Exception ignored) {
            }
        }
    }

    private void unregisterCaptureCallback(Activity activity) {
        if (Build.VERSION.SDK_INT >= 34 && screenCaptureCallback instanceof Activity.ScreenCaptureCallback) {
            try {
                activity.unregisterScreenCaptureCallback((Activity.ScreenCaptureCallback) screenCaptureCallback);
            } catch (Exception ignored) {
            }
            screenCaptureCallback = null;
        }
    }

    @Override
    protected void handleOnDestroy() {
        Activity activity = getActivity();
        if (activity != null) {
            activity.runOnUiThread(() -> {
                activity.getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
                unregisterCaptureCallback(activity);
            });
        }
        super.handleOnDestroy();
    }
}
