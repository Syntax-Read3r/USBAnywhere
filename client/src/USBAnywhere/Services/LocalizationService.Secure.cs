namespace USBAnywhere.Services;

public partial class LocalizationService
{
    private void AddSecurePairingText()
    {
        var labels = new Dictionary<string, (string English, string Spanish)>
        {
            ["secure_title"] = ("Secure pairing · Android", "Emparejamiento seguro · Android"),
            ["secure_address"] = ("Phone IPv4 address", "Dirección IPv4 del teléfono"),
            ["secure_instructions"] = (
                "On Android, choose Secure only. Enter this PC fingerprint there and approve it. Copy the phone fingerprint here. Compare all 64 digits on both screens. Approval disconnects existing USB/IP sessions and replaces the current phone.",
                "En Android, elige Solo seguro. Introduce y aprueba allí la huella del PC. Copia aquí la huella del teléfono. Compara los 64 dígitos en ambas pantallas. Aprobar desconecta las sesiones USB/IP existentes y sustituye al teléfono actual."),
            ["secure_pc"] = ("This PC · SHA-256", "Este PC · SHA-256"),
            ["secure_phone"] = ("Android phone · SHA-256", "Teléfono Android · SHA-256"),
            ["secure_copy"] = ("Copy", "Copiar"),
            ["secure_confirm"] = ("I verified both full fingerprints and approved this PC on Android.", "He verificado ambas huellas completas y aprobado este PC en Android."),
            ["secure_approve"] = ("Approve phone", "Aprobar teléfono"),
            ["secure_reapprove"] = ("Re-pair phone", "Volver a emparejar"),
            ["secure_forget"] = ("Forget phone", "Olvidar teléfono"),
            ["secure_rotate"] = ("Replace PC key", "Cambiar clave del PC"),
            ["secure_replace_warning"] = ("Forget this phone and permanently replace the PC key? Approve both new fingerprints before reconnecting.", "¿Olvidar este teléfono y sustituir definitivamente la clave del PC? Aprueba ambas huellas antes de volver a conectar."),
            ["secure_legacy"] = ("Legacy server · UA2 or six digits", "Servidor clásico · UA2 o seis dígitos"),
            ["secure_legacy_tls"] = ("Pin server certificate for attach only (TLS 1.2 or 1.3)", "Fijar certificado del servidor solo al conectar (TLS 1.2 o 1.3)"),
            ["secure_legacy_warning"] = ("Pairing, listing and control use plaintext. Without a pin, USB data also travels in plaintext.", "El emparejamiento, la lista y el control viajan sin cifrar. Sin huella, los datos USB también viajan sin cifrar."),
            ["secure_invalid"] = ("Check the IPv4 address, fingerprint and approval box.", "Comprueba la dirección IPv4, la huella y la casilla de aprobación."),
            ["secure_unsupported"] = ("Secure pairing requires Windows 11 or Server 2022 with TLS 1.3.", "Se requiere Windows 11 o Server 2022 con TLS 1.3."),
            ["secure_identity_error"] = ("PC key missing or expired. Replace the key and pair again.", "Falta la clave del PC o ha caducado. Cámbiala y vuelve a emparejar."),
            ["secure_save_error"] = ("Pairing failed. Check storage access, stop driver retries and remove kernel boot attachments.", "Error al emparejar. Comprueba el acceso al almacenamiento, detén los reintentos y elimina las conexiones de arranque del kernel."),
            ["secure_Unpaired"] = ("No phone approved", "Ningún teléfono aprobado"),
            ["secure_Paired"] = ("Paired · no active connection", "Emparejado · sin conexión activa"),
            ["secure_Connecting"] = ("Checking mutual TLS…", "Comprobando TLS mutuo…"),
            ["secure_Verified"] = ("Verified · authenticated device list", "Verificado · lista autenticada"),
            ["secure_Attached"] = ("Attached · mutual TLS 1.3", "Conectado · TLS 1.3 mutuo"),
            ["secure_Failed"] = ("Secure connection failed. Check Wi-Fi, sharing and USB permission.", "Error de conexión segura. Comprueba la wifi, el uso compartido y el permiso USB."),
            ["secure_TrustFailed"] = ("Trust check failed. Verify both fingerprints and re-pair.", "Error de confianza. Verifica ambas huellas y vuelve a emparejar."),
            ["secure_match"] = ("No unique device match. Share only the intended device on Android.", "Sin coincidencia única. Comparte solo el dispositivo deseado en Android."),
            ["secure_favorite"] = ("Enable automatic reconnection for this device while USBAnywhere is running?", "¿Activar la reconexión automática de este dispositivo mientras se ejecuta USBAnywhere?")
        };
        foreach (var (language, table) in _translations)
            foreach (var (key, label) in labels)
                table[key] = language == "es" ? label.Spanish : label.English;
    }
}
