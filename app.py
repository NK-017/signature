from flask import Flask, request, render_template, send_file
import os
import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

app = Flask(__name__)

# Dossiers
UPLOAD_FOLDER = "uploads"
SIGNED_FOLDER = "signed"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(SIGNED_FOLDER, exist_ok=True)

# Charger la clé privée
with open("private_key.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=None
    )

# Charger la clé publique
with open("public_key.pem", "rb") as f:
    public_key = serialization.load_pem_public_key(f.read())


# ==============================
# ROUTE 1 : UPLOAD & SIGNATURE
# ==============================
@app.route("/", methods=["GET", "POST"])
def sign_file():
    if request.method == "POST":
        file = request.files["file"]

        if file.filename == "":
            return "Aucun fichier sélectionné"

        filepath = os.path.join(UPLOAD_FOLDER, file.filename)
        file.save(filepath)

        # Lire le fichier
        data = open(filepath, "rb").read()

        # Calcul du hash
        hash_value = hashlib.sha256(data).digest()

        # Signature RSA
        signature = private_key.sign(
            hash_value,
            padding.PKCS1v15(),
            hashes.SHA256()
        )

        # Sauvegarder le fichier signé
        signed_path = os.path.join(
            SIGNED_FOLDER,
            file.filename + ".signed"
        )

        with open(signed_path, "wb") as f:
            f.write(data)
            f.write(b"\n---SIGNATURE---\n")
            f.write(signature)

        return send_file(signed_path, as_attachment=True)

    return render_template("upload_signed.html")


# ==============================
# ROUTE 2 : VERIFICATION
# ==============================
@app.route("/verify", methods=["GET", "POST"])
def verify_file():
    result = None

    if request.method == "POST":
        file = request.files["file"]
        content = file.read()

        try:
            original, signature = content.split(b"\n---SIGNATURE---\n")

            hash_value = hashlib.sha256(original).digest()

            public_key.verify(
                signature,
                hash_value,
                padding.PKCS1v15(),
                hashes.SHA256()
            )

            result = "✅ Signature VALIDE"
        except:
            result = "❌ Signature INVALIDE"

    return render_template("upload_verify.html", result=result)


if __name__ == "__main__":    
    app.run()
    #app.run(debug=True)
