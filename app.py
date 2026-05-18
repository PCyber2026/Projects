from flask import Flask, render_template, request, send_file, session, flash, redirect, url_for
import os
import io
from crypto_utils import generate_key, encrypt_file, decrypt_file

app = Flask(__name__)
app.secret_key = os.urandom(24)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Store encrypted files and hashes temporarily (in production, use a database)
temp_storage = {}

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/generate-key', methods=['POST'])
def generate_secret_key():
    """Generate a new encryption key"""
    key = generate_key()
    session['encryption_key'] = key.decode()
    return {'key': key.decode()}

@app.route('/download-key', methods=['POST'])
def download_key():
    """Download the generated key as a file"""
    key = session.get('encryption_key')
    if not key:
        return {'error': 'No key generated yet'}, 400

    key_file = io.BytesIO(key.encode())
    return send_file(
        key_file,
        as_attachment=True,
        download_name='encryption_key.key',
        mimetype='application/octet-stream'
    )

@app.route('/encrypt', methods=['POST'])
def encrypt():
    """Encrypt uploaded file"""
    if 'file' not in request.files:
        return {'error': 'No file uploaded'}, 400

    file = request.files['file']
    if file.filename == '':
        return {'error': 'No file selected'}, 400

    key = session.get('encryption_key')
    if not key:
        return {'error': 'Please generate a key first'}, 400

    try:
        file_data = file.read()
        encrypted_data, file_hash = encrypt_file(file_data, key.encode())

        # Store encrypted file and hash
        file_id = os.urandom(16).hex()
        temp_storage[file_id] = {
            'data': encrypted_data,
            'hash': file_hash,
            'original_name': file.filename
        }

        return {
            'success': True,
            'file_id': file_id,
            'hash': file_hash,
            'original_name': file.filename
        }
    except Exception as e:
        return {'error': str(e)}, 500

@app.route('/download-encrypted/<file_id>')
def download_encrypted(file_id):
    """Download encrypted file"""
    if file_id not in temp_storage:
        return {'error': 'File not found'}, 404

    file_info = temp_storage[file_id]
    encrypted_file = io.BytesIO(file_info['data'])

    return send_file(
        encrypted_file,
        as_attachment=True,
        download_name=f"encrypted_{file_info['original_name']}.enc",
        mimetype='application/octet-stream'
    )

@app.route('/decrypt', methods=['POST'])
def decrypt():
    """Decrypt uploaded file"""
    if 'encrypted_file' not in request.files or 'key_file' not in request.files:
        return {'error': 'Missing encrypted file or key file'}, 400

    encrypted_file = request.files['encrypted_file']
    key_file = request.files['key_file']
    expected_hash = request.form.get('hash', '').strip()

    if not expected_hash:
        return {'error': 'Hash value is required for verification'}, 400

    try:
        encrypted_data = encrypted_file.read()
        key = key_file.read()

        success, result = decrypt_file(encrypted_data, key, expected_hash)

        if not success:
            return {'error': result}, 400

        # Store decrypted file temporarily
        file_id = os.urandom(16).hex()
        temp_storage[file_id] = {
            'data': result,
            'original_name': encrypted_file.filename.replace('.enc', '').replace('encrypted_', '')
        }

        return {
            'success': True,
            'file_id': file_id,
            'message': 'File decrypted successfully! Hash verified.'
        }
    except Exception as e:
        return {'error': str(e)}, 500

@app.route('/download-decrypted/<file_id>')
def download_decrypted(file_id):
    """Download decrypted file"""
    if file_id not in temp_storage:
        return {'error': 'File not found'}, 404

    file_info = temp_storage[file_id]
    decrypted_file = io.BytesIO(file_info['data'])

    return send_file(
        decrypted_file,
        as_attachment=True,
        download_name=file_info['original_name'],
        mimetype='application/octet-stream'
    )

if __name__ == '__main__':
    app.run(debug=True, port=5000)
