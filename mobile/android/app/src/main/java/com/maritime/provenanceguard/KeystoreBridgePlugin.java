package com.maritime.provenanceguard;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

@CapacitorPlugin(name = "KeystoreBridge")
public class KeystoreBridgePlugin extends Plugin {

    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String PREFS_NAME = "mpg_keystore_vault";
    private static final int GCM_TAG_BITS = 128;

    private SecretKey getOrCreateKey(String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        if (ks.containsAlias(alias)) {
            return (SecretKey) ks.getKey(alias, null);
        }
        KeyGenerator keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build();
        keyGen.init(spec);
        return keyGen.generateKey();
    }

    @PluginMethod
    public void protectPrivateKeys(PluginCall call) {
        String alias = call.getString("alias");
        String plaintextB64 = call.getString("plaintextBase64");
        if (alias == null || plaintextB64 == null) {
            call.reject("alias and plaintextBase64 are required.");
            return;
        }
        try {
            SecretKey key = getOrCreateKey(alias);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key);
            byte[] iv = cipher.getIV();
            byte[] plaintext = Base64.decode(plaintextB64, Base64.NO_WRAP);
            byte[] ciphertext = cipher.doFinal(plaintext);

            SharedPreferences prefs = getContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            prefs.edit()
                    .putString(alias + "_iv", Base64.encodeToString(iv, Base64.NO_WRAP))
                    .putString(alias + "_ct", Base64.encodeToString(ciphertext, Base64.NO_WRAP))
                    .apply();
            call.resolve();
        } catch (Exception e) {
            call.reject("Failed to protect private keys in Android Keystore.", e);
        }
    }

    @PluginMethod
    public void unprotectPrivateKeys(PluginCall call) {
        String alias = call.getString("alias");
        if (alias == null) {
            call.reject("alias is required.");
            return;
        }
        try {
            SharedPreferences prefs = getContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            String ivB64 = prefs.getString(alias + "_iv", null);
            String ctB64 = prefs.getString(alias + "_ct", null);
            if (ivB64 == null || ctB64 == null) {
                call.reject("Protected keys not found for alias.");
                return;
            }
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            SecretKey key = (SecretKey) ks.getKey(alias, null);
            if (key == null) {
                call.reject("Android Keystore key missing.");
                return;
            }
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, Base64.decode(ivB64, Base64.NO_WRAP)));
            byte[] plaintext = cipher.doFinal(Base64.decode(ctB64, Base64.NO_WRAP));

            JSObject ret = new JSObject();
            ret.put("plaintextBase64", Base64.encodeToString(plaintext, Base64.NO_WRAP));
            call.resolve(ret);
        } catch (Exception e) {
            call.reject("Failed to unwrap private keys from Android Keystore.", e);
        }
    }

    @PluginMethod
    public void hasKeys(PluginCall call) {
        String alias = call.getString("alias");
        if (alias == null) {
            call.reject("alias is required.");
            return;
        }
        SharedPreferences prefs = getContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        boolean exists = prefs.contains(alias + "_ct") && prefs.contains(alias + "_iv");
        JSObject ret = new JSObject();
        ret.put("exists", exists);
        call.resolve(ret);
    }

    @PluginMethod
    public void deleteKeys(PluginCall call) {
        String alias = call.getString("alias");
        if (alias == null) {
            call.reject("alias is required.");
            return;
        }
        try {
            SharedPreferences prefs = getContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            prefs.edit().remove(alias + "_iv").remove(alias + "_ct").apply();
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias);
            }
            call.resolve();
        } catch (Exception e) {
            call.reject("Failed to delete Keystore keys.", e);
        }
    }
}
