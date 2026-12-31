import sys
import io
import base64
import os
import zlib
from datetime import datetime
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QLabel, QPushButton, QTextEdit,
    QFileDialog, QVBoxLayout, QHBoxLayout, QDialog, QMessageBox, QLineEdit, QPlainTextEdit, QInputDialog
)
from PyQt5.QtGui import QPixmap, QTextCursor
from PyQt5.QtCore import Qt
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from stegano import lsb
from PIL import Image
import wave

# --- Mode Selection Dialog ---
class ModeDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Select Steganography Mode")
        self.setStyleSheet("background: #000; color: #fff;")
        self.setFixedSize(350, 160)
        layout = QVBoxLayout()
        label = QLabel("Where do you want to hide your data?")
        label.setStyleSheet("font-size: 15px;")
        layout.addWidget(label, alignment=Qt.AlignCenter)
        self.image_btn = QPushButton("Image Steganography")
        self.audio_btn = QPushButton("Audio Steganography")
        for btn in (self.image_btn, self.audio_btn):
            btn.setStyleSheet("""
                QPushButton {
                    background: #222;
                    color: #fff;
                    border: 1px solid #333;
                    padding: 10px;
                    font-size: 14px;
                }
                QPushButton:hover {
                    background: #222;
                    border: 1px solid #0f0;
                    color: #0f0;
                }
            """)
            layout.addWidget(btn)
        self.setLayout(layout)
        self.mode = None
        self.image_btn.clicked.connect(self.select_image)
        self.audio_btn.clicked.connect(self.select_audio)

    def select_image(self):
        self.mode = "image"
        self.accept()

    def select_audio(self):
        self.mode = "audio"
        self.accept()

# --- Main Window ---
class StegoCryptoApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Steganography & Cryptography Tool")
        self.setMinimumSize(900, 700)
        self.setStyleSheet("""
            QMainWindow {
                background: #111;
            }
            QLabel, QPlainTextEdit, QTextEdit {
                color: #eee;
                font-family: 'Consolas', 'Fira Mono', monospace;
                font-size: 15px;
            }
            QPushButton {
                background: #222;
                color: #fff;
                border: 1px solid #333;
                padding: 8px 18px;
                font-size: 14px;
            }
            QPushButton:hover {
                background: #181;
                color: #0f0;
                border: 1px solid #0f0;
            }
            QLineEdit {
                background: #181818;
                color: #fff;
                border: 1px solid #333;
                font-size: 15px;
                padding: 4px;
            }
        """)
        self.fernet = None
        self.mode = None
        self.img_label = None
        self.log_area = None

        # pepper (hardcoded strong random string)
        self.PEPPER = "b1f2d3a6c9e4f8a1d7c3b9f0e2a4d6c8"  # hardcoded pepper

        self.init_key_dialog()
        self.init_mode_dialog()
        self.init_ui()

    def init_key_dialog(self):
        # Password and salt dialog (modal)
        while True:
            password, ok1 = QInputDialog.getText(self, "Password", "Enter password:", QLineEdit.Password)
            if not ok1 or not password:
                sys.exit()
            salt, ok2 = QInputDialog.getText(self, "Salt", "Enter salt:", QLineEdit.Normal)
            if not ok2 or not salt:
                sys.exit()
            try:
                salt_bytes = (salt + self.PEPPER).encode()
                kdf = PBKDF2HMAC(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=salt_bytes,
                    iterations=600000,
                )
                key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
                self.fernet = Fernet(key)
                break
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Key generation failed: {str(e)}")

    def init_mode_dialog(self):
        dlg = ModeDialog()
        if dlg.exec_() == QDialog.Accepted:
            self.mode = dlg.mode
        else:
            sys.exit()

    def clear_layout(self):
        # Remove and delete existing widgets in the central layout
        if not hasattr(self, 'central') or self.central is None:
            return
        layout = self.layout
        if layout is None:
            return
        while layout.count():
            item = layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()

    def back_to_mode_selection(self):
        dlg = ModeDialog()
        if dlg.exec_() == QDialog.Accepted:
            self.mode = dlg.mode
            self.clear_layout()
            self.init_ui()
        else:
            sys.exit()

    def init_ui(self):
        self.central = QWidget()
        self.setCentralWidget(self.central)
        self.layout = QVBoxLayout(self.central)
        self.layout.setContentsMargins(30, 20, 30, 20)
        self.layout.setSpacing(18)
        if self.mode == "image":
            self.init_image_ui()
        else:
            self.init_audio_ui()

    # --- IMAGE STEGANOGRAPHY UI ---
    def init_image_ui(self):
        # Back button
        back_btn_layout = QHBoxLayout()
        self.back_btn = QPushButton("Back to Mode Selection")
        back_btn_layout.addWidget(self.back_btn)
        back_btn_layout.addStretch(1)
        self.layout.addLayout(back_btn_layout)
        self.back_btn.clicked.connect(self.back_to_mode_selection)

        # Message entry
        msg_label = QLabel("Enter Message:")
        self.layout.addWidget(msg_label)
        self.msg_entry = QTextEdit()
        self.msg_entry.setFixedHeight(90)
        self.layout.addWidget(self.msg_entry)

        # Capacity indicator
        self.capacity_label = QLabel("")
        self.capacity_label.setStyleSheet("color: #0f0; font-size: 13px;")
        self.layout.addWidget(self.capacity_label)
        self.update_image_capacity_indicator()
        self.msg_entry.textChanged.connect(self.update_image_capacity_indicator)

        # Image preview
        self.img_label = QLabel("Image preview will appear here")
        self.img_label.setFixedSize(320, 320)
        self.msg_entry.setStyleSheet("color: #000; background: #fff;")
        self.img_label.setAlignment(Qt.AlignCenter)
        self.layout.addWidget(self.img_label, alignment=Qt.AlignCenter)

        # Buttons
        btn_layout = QHBoxLayout()
        self.enc_btn = QPushButton("Encrypt & Hide Message")
        self.dec_btn = QPushButton("Decrypt Message")
        btn_layout.addWidget(self.enc_btn)
        btn_layout.addWidget(self.dec_btn)
        self.layout.addLayout(btn_layout)
        self.enc_btn.clicked.connect(self.encrypt_and_hide_image)
        self.dec_btn.clicked.connect(self.decrypt_and_show_image)

        # Drag & Drop
        self.setAcceptDrops(True)

        # Status bar
        self.status = QLabel("")
        self.status.setStyleSheet("color: #0f0; font-size: 13px;")
        self.layout.addWidget(self.status)

        # Log area
        log_label = QLabel("History / Log:")
        self.layout.addWidget(log_label)
        self.log_area = QPlainTextEdit()
        self.log_area.setReadOnly(True)
        self.log_area.setStyleSheet("background: #111; color: #0f0; font-size: 13px; border: 1px solid #333;")
        self.layout.addWidget(self.log_area, stretch=1)

    def update_image_capacity_indicator(self):
        # stegano.lsb uses PNG bit capacity; we provide an approximate character estimate based on common lsb usage.
        # Without loaded image, show only message size indicator.
        if not self.msg_entry:
            return
        message = self.msg_entry.toPlainText()
        compressed = zlib.compress(message.encode())
        # Fernet returns urlsafe base64 token; estimate safe char count by token size
        # 3 chars per byte base64 approx.
        est_token_chars = (len(compressed) + 128)  # rough overhead
        self.capacity_label.setText(f"Capacity Left (chars): ~{max(0, 1024 - est_token_chars)}")

    def log(self, message):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.log_area.appendPlainText(f"[{timestamp}] {message}")
        self.log_area.moveCursor(QTextCursor.End)

    def show_image_preview(self, image_path):
        try:
            with Image.open(image_path) as img:
                img.thumbnail((320, 320))
                buf = io.BytesIO()
                img.save(buf, format="PNG")
            pixmap = QPixmap()
            if not pixmap.loadFromData(buf.getvalue(), "PNG"):
                raise ValueError("Unable to decode preview image.")
            self.img_label.setPixmap(pixmap)
            self.img_label.setText("")
            self.log(f"Previewed image: {os.path.basename(image_path)}")
        except Exception as e:
            self.img_label.setText("Cannot preview image")
            self.log(f"Failed to preview image: {str(e)}")

    def encrypt_and_hide_image(self):
        message = self.msg_entry.toPlainText().strip()
        if not message:
            QMessageBox.warning(self, "Error", "Please enter a message")
            self.log("No message entered for encryption.")
            return

        self.log(f"Data entered for hiding")

        # compression before encryption
        compressed = zlib.compress(message.encode())

        # Note: Fernet expects plaintext bytes; use compressed data as plaintext
        encrypted_message = self.fernet.encrypt(compressed)

        input_image, _ = QFileDialog.getOpenFileName(self, "Select Image", "", "PNG Files (*.png)")
        if not input_image:
            self.log("No image selected for hiding message.")
            return
        self.show_image_preview(input_image)
        try:
            secret = lsb.hide(input_image, encrypted_message.decode())
            output_image, _ = QFileDialog.getSaveFileName(self, "Save Image With Hidden Message", "", "PNG Files (*.png)")
            if output_image:
                secret.save(output_image)
                self.status.setText("Message encrypted and hidden successfully!")
                self.log(f"Message hidden in image: {os.path.basename(output_image)}")
                self.show_image_preview(output_image)
            else:
                self.log("Save operation cancelled.")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"An error occurred: {str(e)}")
            self.log(f"Error during encryption/hiding: {str(e)}")

    def decrypt_and_show_image(self):
        input_image, _ = QFileDialog.getOpenFileName(self, "Select Image With Hidden Message", "", "PNG Files (*.png)")
        if not input_image:
            self.log("No image selected for decryption.")
            return
        self.show_image_preview(input_image)
        try:
            encrypted_message = lsb.reveal(input_image)
            if not encrypted_message:
                QMessageBox.warning(self, "Error", "No hidden message found in this image")
                self.log("No hidden message found in selected image.")
                return

            decrypted_compressed = self.fernet.decrypt(encrypted_message.encode())
            decrypted_message = zlib.decompress(decrypted_compressed).decode()

            self.msg_entry.setPlainText(decrypted_message)
            self.status.setText("Message decrypted successfully!")
            self.log(f"Message revealed from image: {os.path.basename(input_image)}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"An error occurred: {str(e)}")
            self.log(f"Error during decryption/revealing: {str(e)}")

    # --- AUDIO STEGANOGRAPHY UI ---
    def init_audio_ui(self):
        # Back button
        back_btn_layout = QHBoxLayout()
        self.back_btn = QPushButton("Back to Mode Selection")
        back_btn_layout.addWidget(self.back_btn)
        back_btn_layout.addStretch(1)
        self.layout.addLayout(back_btn_layout)
        self.back_btn.clicked.connect(self.back_to_mode_selection)

        msg_label = QLabel("Enter Message:")
        self.layout.addWidget(msg_label)
        self.audio_msg_entry = QTextEdit()
        self.audio_msg_entry.setFixedHeight(90)
        self.audio_msg_entry.setStyleSheet("color: #000; background: #fff;")
        self.layout.addWidget(self.audio_msg_entry)

        # Capacity indicator
        self.capacity_label = QLabel("")
        self.capacity_label.setStyleSheet("color: #0f0; font-size: 13px;")
        self.layout.addWidget(self.capacity_label)
        self.update_audio_capacity_indicator()
        self.audio_msg_entry.textChanged.connect(self.update_audio_capacity_indicator)

        btn_layout = QHBoxLayout()
        self.audio_enc_btn = QPushButton("Encrypt & Hide Message in Audio")
        self.audio_dec_btn = QPushButton("Decrypt Message from Audio")
        btn_layout.addWidget(self.audio_enc_btn)
        btn_layout.addWidget(self.audio_dec_btn)
        self.layout.addLayout(btn_layout)
        self.audio_enc_btn.clicked.connect(self.encrypt_and_hide_audio)
        self.audio_dec_btn.clicked.connect(self.decrypt_and_show_audio)

        self.audio_status = QLabel("")
        self.audio_status.setStyleSheet("color: #0f0; font-size: 13px;")
        self.layout.addWidget(self.audio_status)

        log_label = QLabel("History / Log:")
        self.layout.addWidget(log_label)
        self.audio_log_area = QPlainTextEdit()
        self.audio_log_area.setReadOnly(True)
        self.audio_log_area.setStyleSheet("background: #111; color: #0f0; font-size: 13px; border: 1px solid #333;")
        self.layout.addWidget(self.audio_log_area, stretch=1)

        # Drag & Drop
        self.setAcceptDrops(True)

    def update_audio_capacity_indicator(self):
        if not self.audio_msg_entry:
            return
        message = self.audio_msg_entry.toPlainText()
        compressed = zlib.compress(message.encode())
        est_token_chars = (len(compressed) + 128)
        self.capacity_label.setText(f"Capacity Left (chars): ~{max(0, 1024 - est_token_chars)}")

    def audio_log(self, message):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.audio_log_area.appendPlainText(f"[{timestamp}] {message}")
        self.audio_log_area.moveCursor(QTextCursor.End)

    def encrypt_and_hide_audio(self):
        message = self.audio_msg_entry.toPlainText().strip()
        if not message:
            QMessageBox.warning(self, "Error", "Please enter a message")
            self.audio_log("No message entered for encryption.")
            return

        self.audio_log(f"Data entered for hiding")

        # compression before encryption
        compressed = zlib.compress(message.encode())
        encrypted_message = self.fernet.encrypt(compressed).decode()

        # delimiter for robust extraction
        delimiter = "###END###"
        payload = encrypted_message + delimiter

        input_audio, _ = QFileDialog.getOpenFileName(self, "Select WAV Audio File", "", "WAV Files (*.wav)")
        if not input_audio:
            self.audio_log("No audio file selected for hiding message.")
            return
        output_audio, _ = QFileDialog.getSaveFileName(self, "Save Audio With Hidden Message", "", "WAV Files (*.wav)")
        if not output_audio:
            self.audio_log("Save operation cancelled.")
            return
        try:
            self.hide_message_in_wav(input_audio, output_audio, payload, delimiter)
            self.audio_status.setText("Message encrypted and hidden in audio successfully!")
            self.audio_log(f"Message hidden in audio: {os.path.basename(output_audio)}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"An error occurred: {str(e)}")
            self.audio_log(f"Error during encryption/hiding: {str(e)}")

    def hide_message_in_wav(self, input_wav, output_wav, message, delimiter):
        with wave.open(input_wav, mode='rb') as song:
            params = song.getparams()
            frame_bytes = bytearray(song.readframes(song.getnframes()))

        for ch in message:
            if ord(ch) > 255:
                raise ValueError("Audio payload must contain single-byte characters.")

        bits = ''.join(f'{ord(ch):08b}' for ch in message)
        if len(bits) > len(frame_bytes):
            raise ValueError("Message too large to hide in this audio file.")

        for i, bit in enumerate(bits):
            frame_bytes[i] = (frame_bytes[i] & 254) | int(bit)

        with wave.open(output_wav, 'wb') as fd:
            fd.setparams(params)
            fd.writeframes(bytes(frame_bytes))

    def decrypt_and_show_audio(self):
        input_audio, _ = QFileDialog.getOpenFileName(self, "Select WAV Audio File With Hidden Message", "", "WAV Files (*.wav)")
        if not input_audio:
            self.audio_log("No audio file selected for decryption.")
            return
        try:
            delimiter = "###END###"
            message = self.reveal_message_from_wav(input_audio, delimiter=delimiter)
            if not message:
                QMessageBox.warning(self, "Error", "No hidden message found in this audio file")
                self.audio_log("No hidden message found in selected audio file.")
                return

            encrypted_message = message.split(delimiter, 1)[0] if delimiter in message else message

            decrypted_compressed = self.fernet.decrypt(encrypted_message.encode())
            decrypted_message = zlib.decompress(decrypted_compressed).decode()

            self.audio_msg_entry.setPlainText(decrypted_message)
            self.audio_status.setText("Message decrypted successfully!")
            self.audio_log(f"Message revealed from audio: {os.path.basename(input_audio)}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"An error occurred: {str(e)}")
            self.audio_log(f"Error during decryption/revealing: {str(e)}")

    def reveal_message_from_wav(self, stego_wav, delimiter="###END###"):
        with wave.open(stego_wav, mode='rb') as song:
            frame_bytes = song.readframes(song.getnframes())

        total_chars = len(frame_bytes) // 8
        chars = []
        delim_len = len(delimiter) if delimiter else 0

        for i in range(total_chars):
            byte_val = 0
            base = i * 8
            for offset in range(8):
                byte_val = (byte_val << 1) | (frame_bytes[base + offset] & 1)
            chars.append(chr(byte_val))
            if delim_len and len(chars) >= delim_len and "".join(chars[-delim_len:]) == delimiter:
                return "".join(chars)

        if delimiter:
            return ""
        return "".join(chars)

    # Drag & Drop handlers
    def dragEnterEvent(self, event):
        event.accept()

    def dropEvent(self, event):
        # Accept dropped files for the current mode
        urls = event.mimeData().urls()
        if not urls:
            return
        path = urls[0].toLocalFile()
        if not path:
            return
        if self.mode == "image":
            if path.lower().endswith('.png'):
                self.show_image_preview(path)
                self.status.setText("Image loaded via drag & drop")
                self.log(f"Dropped image: {os.path.basename(path)}")
        else:
            if path.lower().endswith('.wav'):
                self.audio_status.setText("Audio loaded via drag & drop")
                self.audio_log(f"Dropped audio: {os.path.basename(path)}")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = StegoCryptoApp()
    window.show()
    sys.exit(app.exec_())

    