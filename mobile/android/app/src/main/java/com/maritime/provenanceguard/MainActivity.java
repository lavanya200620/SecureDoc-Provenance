package com.maritime.provenanceguard;

import android.os.Bundle;
import androidx.activity.OnBackPressedCallback;
import com.getcapacitor.BridgeActivity;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

public class MainActivity extends BridgeActivity {

    @CapacitorPlugin(name = "AppLifecycle")
    public static class AppLifecyclePlugin extends Plugin {
        @PluginMethod
        public void exitApp(PluginCall call) {
            getActivity().runOnUiThread(() -> {
                getActivity().finish();
            });
            call.resolve();
        }
    }

    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(KeystoreBridgePlugin.class);
        registerPlugin(DocumentStoragePlugin.class);
        registerPlugin(ScreenSecurityPlugin.class);
        registerPlugin(AppLifecyclePlugin.class);
        super.onCreate(savedInstanceState);

        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                if (getBridge() != null && getBridge().getWebView() != null) {
                    getBridge().getWebView().post(() ->
                        getBridge().getWebView().evaluateJavascript(
                            "window.dispatchEvent(new CustomEvent('pg-android-back'));",
                            null
                        )
                    );
                } else {
                    setEnabled(false);
                    getOnBackPressedDispatcher().onBackPressed();
                }
            }
        });
    }
}
