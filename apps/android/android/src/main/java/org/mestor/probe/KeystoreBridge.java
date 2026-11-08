package org.mestor.probe;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public final class KeystoreBridge {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final String ALIAS = "mestor.device-seed-wrap.v1";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int NONCE_BYTES = 12;
    private static final int SEED_BYTES = 32;
    private static final int BLOB_BYTES = NONCE_BYTES + SEED_BYTES + 16;

    private KeystoreBridge() {}

    private static synchronized SecretKey key(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance(PROVIDER);
        store.load(null);
        if (!store.containsAlias(ALIAS) && create) {
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER);
            generator.init(new KeyGenParameterSpec.Builder(
                    ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true)
                    .build());
            return generator.generateKey();
        }
        Key key = store.getKey(ALIAS, null);
        if (!(key instanceof SecretKey)) {
            throw new GeneralSecurityException("Mestor wrapping key unavailable");
        }
        return (SecretKey) key;
    }

    public static byte[] wrap(byte[] seed, byte[] context) throws Exception {
        try {
            if (seed.length != SEED_BYTES || context.length != 32) {
                throw new GeneralSecurityException("Invalid Mestor device record");
            }
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key(true));
            cipher.updateAAD(context);
            byte[] encrypted = cipher.doFinal(seed);
            byte[] nonce = cipher.getIV();
            if (nonce.length != NONCE_BYTES || encrypted.length != BLOB_BYTES - NONCE_BYTES) {
                throw new GeneralSecurityException("Invalid Mestor wrapping result");
            }
            byte[] blob = Arrays.copyOf(nonce, BLOB_BYTES);
            System.arraycopy(encrypted, 0, blob, NONCE_BYTES, encrypted.length);
            return blob;
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    public static byte[] unwrap(byte[] blob, byte[] context) throws Exception {
        if (blob.length != BLOB_BYTES || context.length != 32) {
            throw new GeneralSecurityException("Invalid Mestor device record");
        }
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, blob, 0, NONCE_BYTES));
        cipher.updateAAD(context);
        try {
            return cipher.doFinal(blob, NONCE_BYTES, blob.length - NONCE_BYTES);
        } catch (AEADBadTagException invalidTag) {
            return null;
        }
    }
}
