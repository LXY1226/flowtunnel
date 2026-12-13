package io.flowtunnel;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import static java.nio.charset.StandardCharsets.UTF_8;

final class Profiles {
    private final SharedPreferences prefs;
    private final SecretKey key;

    Profiles(Context context) throws Exception {
        prefs = context.getSharedPreferences("profiles", Context.MODE_PRIVATE);
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (!store.containsAlias("profiles")) {
            KeyGenerator generator = KeyGenerator.getInstance("AES", "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder("profiles",
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes("GCM").setEncryptionPaddings("NoPadding").build());
            generator.generateKey();
        }
        key = (SecretKey) store.getKey("profiles", null);
    }

    java.util.Set<String> names() {
        return new java.util.TreeSet<>(prefs.getAll().keySet());
    }

    void remove(String name) {
        prefs.edit().remove(name).apply();
    }

    void save(String name, Profile profile) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key);
        c.updateAAD(name.getBytes(UTF_8));
        byte[] data = c.doFinal(profile.encode().getBytes(UTF_8));
        prefs.edit().putString(name, Base64.encodeToString(c.getIV(), Base64.NO_WRAP)
                + "." + Base64.encodeToString(data, Base64.NO_WRAP)).apply();
    }

    Profile load(String name) throws Exception {
        String[] parts = prefs.getString(name, "").split("[.]");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Base64.decode(parts[0], 0)));
        c.updateAAD(name.getBytes(UTF_8));
        return Profile.decode(new String(c.doFinal(Base64.decode(parts[1], 0)), UTF_8));
    }
}
