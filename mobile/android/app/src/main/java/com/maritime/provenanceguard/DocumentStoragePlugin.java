package com.maritime.provenanceguard;

import android.content.ClipData;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.media.MediaScannerConnection;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;

import androidx.core.content.FileProvider;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

@CapacitorPlugin(name = "DocumentStorage")
public class DocumentStoragePlugin extends Plugin {

    private static final Set<String> ALLOWED_ROLES = new HashSet<>(Arrays.asList("Officer_Admin", "Recipient", "ProvenanceGuard"));
    private static final Set<String> ALLOWED_CATEGORIES = new HashSet<>(Arrays.asList(
            "Encrypted", "Decrypted", "Reports", "Verification", "HashChain", "Leak_Evidence", "Verification_Reports"
    ));

    private String sanitizeFilename(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "document.bin";
        }
        String name = raw.replace('\\', '_').replace('/', '_').replace("..", "_").trim();
        name = name.replaceAll("[\\x00-\\x1F:*?\"<>|]", "_");
        if (name.isEmpty() || name.equals(".") || name.equals("..")) {
            return "document.bin";
        }
        return name;
    }

    private String[] splitNameAndExt(String filename) {
        int dot = filename.lastIndexOf('.');
        if (dot <= 0 || dot == filename.length() - 1) {
            return new String[]{filename, ""};
        }
        return new String[]{filename.substring(0, dot), filename.substring(dot)};
    }

    @PluginMethod
    public void saveToDownloads(PluginCall call) {
        String roleFolder = call.getString("roleFolder");
        String recipientFolder = call.getString("recipientFolder");
        String categoryFolder = call.getString("categoryFolder");
        String rawFilename = call.getString("filename");
        String mimeType = call.getString("mimeType", "application/octet-stream");
        String dataBase64 = call.getString("dataBase64");

        if (roleFolder != null && !roleFolder.trim().isEmpty() && !ALLOWED_ROLES.contains(roleFolder)) {
            call.reject("Invalid roleFolder. Must be Officer_Admin, Recipient, or ProvenanceGuard.");
            return;
        }
        if (categoryFolder == null || !ALLOWED_CATEGORIES.contains(categoryFolder)) {
            call.reject("Invalid categoryFolder. Must be Encrypted, Decrypted, Leak_Evidence, or Verification_Reports.");
            return;
        }
        if (dataBase64 == null || dataBase64.isEmpty()) {
            call.reject("File payload is empty.");
            return;
        }

        byte[] bytes;
        try {
            bytes = Base64.decode(dataBase64, Base64.DEFAULT);
        } catch (IllegalArgumentException ex) {
            call.reject("Invalid Base64 file payload.", ex);
            return;
        }
        if (bytes == null || bytes.length == 0) {
            call.reject("Decoded file payload is empty.");
            return;
        }

        String safeFilename = sanitizeFilename(rawFilename);
        String relativeDir;
        if ("HashChain".equals(categoryFolder)) {
            relativeDir = Environment.DIRECTORY_DOWNLOADS + "/ProvenanceGuard/HashChain/";
        } else if (recipientFolder != null && !recipientFolder.trim().isEmpty()) {
            String safeRecFolder = sanitizeFilename(recipientFolder);
            relativeDir = Environment.DIRECTORY_DOWNLOADS + "/ProvenanceGuard/" + safeRecFolder + "/" + categoryFolder + "/";
        } else {
            boolean flatProvenanceFolder = roleFolder == null || roleFolder.trim().isEmpty() || "ProvenanceGuard".equals(roleFolder);
            relativeDir = flatProvenanceFolder
                    ? (Environment.DIRECTORY_DOWNLOADS + "/ProvenanceGuard/" + categoryFolder + "/")
                    : (Environment.DIRECTORY_DOWNLOADS + "/ProvenanceGuard/" + roleFolder + "/" + categoryFolder + "/");
        }

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ContentResolver resolver = getContext().getContentResolver();
                String uniqueName = resolveUniqueMediaStoreName(resolver, relativeDir, safeFilename);

                ContentValues values = new ContentValues();
                values.put(MediaStore.MediaColumns.DISPLAY_NAME, uniqueName);
                values.put(MediaStore.MediaColumns.MIME_TYPE, mimeType != null && !mimeType.isEmpty() ? mimeType : "application/octet-stream");
                values.put(MediaStore.MediaColumns.RELATIVE_PATH, relativeDir);
                values.put(MediaStore.MediaColumns.IS_PENDING, 1);

                Uri uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri == null) {
                    call.reject("Failed to create MediaStore Downloads entry.");
                    return;
                }

                try (OutputStream out = resolver.openOutputStream(uri)) {
                    if (out == null) {
                        resolver.delete(uri, null, null);
                        call.reject("Failed to open output stream for Downloads file.");
                        return;
                    }
                    out.write(bytes);
                    out.flush();
                } catch (Exception writeEx) {
                    resolver.delete(uri, null, null);
                    throw writeEx;
                }

                ContentValues doneValues = new ContentValues();
                doneValues.put(MediaStore.MediaColumns.IS_PENDING, 0);
                resolver.update(uri, doneValues, null, null);

                long verifiedBytes = measureUriBytes(resolver, uri);
                if (verifiedBytes != bytes.length) {
                    call.reject("Saved file size verification failed (expected " + bytes.length + ", got " + verifiedBytes + ").");
                    return;
                }

                JSObject res = new JSObject();
                res.put("uri", uri.toString());
                res.put("relativePath", "Download/ProvenanceGuard/" + roleFolder + "/" + categoryFolder + "/" + uniqueName);
                res.put("folderPath", "Download/ProvenanceGuard/" + roleFolder + "/" + categoryFolder + "/");
                res.put("filename", uniqueName);
                res.put("byteSize", verifiedBytes);
                res.put("verified", true);
                call.resolve(res);
                return;
            }

            // Legacy Android <= 9 (API 24-28)
            File downloadsRoot = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
            File targetDir = new File(downloadsRoot, "ProvenanceGuard/" + roleFolder + "/" + categoryFolder);
            if (!targetDir.exists() && !targetDir.mkdirs()) {
                call.reject("Failed to create Downloads/ProvenanceGuard folder.");
                return;
            }

            File outFile = resolveUniqueLegacyFile(targetDir, safeFilename);
            try (FileOutputStream fos = new FileOutputStream(outFile)) {
                fos.write(bytes);
                fos.getFD().sync();
            }

            if (!outFile.exists() || outFile.length() != bytes.length) {
                call.reject("Legacy file write verification failed.");
                return;
            }

            MediaScannerConnection.scanFile(
                    getContext(),
                    new String[]{outFile.getAbsolutePath()},
                    new String[]{mimeType},
                    null
            );

            Uri fileUri = FileProvider.getUriForFile(
                    getContext(),
                    getContext().getPackageName() + ".fileprovider",
                    outFile
            );

            JSObject res = new JSObject();
            res.put("uri", fileUri.toString());
            res.put("relativePath", "Download/ProvenanceGuard/" + roleFolder + "/" + categoryFolder + "/" + outFile.getName());
            res.put("folderPath", "Download/ProvenanceGuard/" + roleFolder + "/" + categoryFolder + "/");
            res.put("filename", outFile.getName());
            res.put("byteSize", outFile.length());
            res.put("verified", true);
            call.resolve(res);
        } catch (Exception ex) {
            call.reject("Failed to save document to Downloads: " + ex.getMessage(), ex);
        }
    }

    private String resolveUniqueMediaStoreName(ContentResolver resolver, String relativeDir, String baseFilename) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return baseFilename;
        String[] parts = splitNameAndExt(baseFilename);
        String stem = parts[0];
        String ext = parts[1];
        String candidate = baseFilename;
        int counter = 1;
        while (mediaStoreFileExists(resolver, relativeDir, candidate)) {
            candidate = stem + " (" + counter + ")" + ext;
            counter++;
        }
        return candidate;
    }

    private boolean mediaStoreFileExists(ContentResolver resolver, String relativeDir, String displayName) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false;
        String selection = MediaStore.MediaColumns.RELATIVE_PATH + "=? AND " + MediaStore.MediaColumns.DISPLAY_NAME + "=?";
        String[] args = new String[]{relativeDir, displayName};
        try (Cursor c = resolver.query(
                MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                new String[]{MediaStore.MediaColumns._ID},
                selection,
                args,
                null
        )) {
            return c != null && c.moveToFirst();
        }
    }

    private File resolveUniqueLegacyFile(File dir, String baseFilename) {
        String[] parts = splitNameAndExt(baseFilename);
        String stem = parts[0];
        String ext = parts[1];
        File candidate = new File(dir, baseFilename);
        int counter = 1;
        while (candidate.exists()) {
            candidate = new File(dir, stem + " (" + counter + ")" + ext);
            counter++;
        }
        return candidate;
    }

    private long measureUriBytes(ContentResolver resolver, Uri uri) {
        long total = 0;
        byte[] buf = new byte[8192];
        try (InputStream in = resolver.openInputStream(uri)) {
            if (in == null) return -1;
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
            }
            return total;
        } catch (Exception ex) {
            return -1;
        }
    }

    @PluginMethod
    public void checkFileExists(PluginCall call) {
        String uriStr = call.getString("uri");
        if (uriStr == null || uriStr.trim().isEmpty()) {
            JSObject out = new JSObject();
            out.put("exists", false);
            call.resolve(out);
            return;
        }
        try {
            Uri uri = Uri.parse(uriStr);
            long size = measureUriBytes(getContext().getContentResolver(), uri);
            JSObject out = new JSObject();
            out.put("exists", size > 0);
            out.put("byteSize", size);
            call.resolve(out);
        } catch (Exception ex) {
            JSObject out = new JSObject();
            out.put("exists", false);
            call.resolve(out);
        }
    }

    private String resolveMimeType(String providedMime, String uriStr) {
        if (providedMime != null && !providedMime.trim().isEmpty()
                && !providedMime.equalsIgnoreCase("application/octet-stream")
                && !providedMime.equalsIgnoreCase("*/*")) {
            return providedMime.trim();
        }
        try {
            Uri uri = Uri.parse(uriStr);
            String detected = getContext().getContentResolver().getType(uri);
            if (detected != null && !detected.isEmpty() && !detected.equalsIgnoreCase("application/octet-stream")) {
                return detected;
            }
        } catch (Exception ignored) {
        }
        String lower = uriStr.toLowerCase();
        if (lower.endsWith(".pdf")) return "application/pdf";
        if (lower.endsWith(".docx")) return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        if (lower.endsWith(".doc")) return "application/msword";
        if (lower.endsWith(".xlsx")) return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
        if (lower.endsWith(".xls")) return "application/vnd.ms-excel";
        if (lower.endsWith(".pptx")) return "application/vnd.openxmlformats-officedocument.presentationml.presentation";
        if (lower.endsWith(".ppt")) return "application/vnd.ms-powerpoint";
        if (lower.endsWith(".txt")) return "text/plain";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
        return providedMime != null && !providedMime.trim().isEmpty() ? providedMime.trim() : "*/*";
    }

    @PluginMethod
    public void openFile(PluginCall call) {
        String uriStr = call.getString("uri");
        String rawMimeType = call.getString("mimeType", "*/*");
        if (uriStr == null || uriStr.trim().isEmpty()) {
            call.reject("Missing file URI.");
            return;
        }
        try {
            Uri uri = Uri.parse(uriStr);
            String mimeType = resolveMimeType(rawMimeType, uriStr);
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(uri, mimeType);
            intent.setClipData(ClipData.newRawUri("ProvenanceGuardDocument", uri));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);

            PackageManager pm = getContext().getPackageManager();
            if (intent.resolveActivity(pm) == null) {
                call.reject("No compatible application is installed on this device to open files of type " + mimeType + ".");
                return;
            }

            Intent chooser = Intent.createChooser(intent, "Open Document");
            chooser.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
            getContext().startActivity(chooser);
            call.resolve();
        } catch (Exception ex) {
            call.reject("No application available to open this file: " + ex.getMessage(), ex);
        }
    }

    @PluginMethod
    public void deleteFile(PluginCall call) {
        String uriStr = call.getString("uri");
        if (uriStr == null || uriStr.trim().isEmpty()) {
            JSObject out = new JSObject();
            out.put("deleted", false);
            call.resolve(out);
            return;
        }
        try {
            int count = getContext().getContentResolver().delete(Uri.parse(uriStr), null, null);
            JSObject out = new JSObject();
            out.put("deleted", count > 0);
            call.resolve(out);
        } catch (Exception ex) {
            JSObject out = new JSObject();
            out.put("deleted", false);
            call.resolve(out);
        }
    }
}
