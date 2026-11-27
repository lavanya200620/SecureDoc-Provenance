package com.maritime.provenanceguard;

import android.os.Bundle;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(KeystoreBridgePlugin.class);
        super.onCreate(savedInstanceState);
    }
}
