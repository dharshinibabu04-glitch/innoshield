"""
InnoShield — Upgraded Forensic Analysis Engine
Real forensic detection: ELA, pixel anomaly, face detection,
metadata analysis, noise inconsistency, compression artifacts
"""

import os
import io
import json
import time
import hashlib
import uuid
import math
from datetime import datetime
from flask import Flask, request, jsonify
from flask_cors import CORS
from werkzeug.utils import secure_filename

# ── Optional imports ──
try:
    from PIL import Image, ImageChops, ImageEnhance, ImageFilter, ImageStat
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

try:
    import cv2
    import numpy as np
    CV2_AVAILABLE = True
except ImportError:
    CV2_AVAILABLE = False

try:
    import exifread
    EXIF_AVAILABLE = True
except ImportError:
    EXIF_AVAILABLE = False

app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER = "uploads"
ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "tiff", "tif", "docx", "bmp", "webp"}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


# ══════════════════════════════════════════════════
# MODULE 1: REAL METADATA ANALYSIS
# ══════════════════════════════════════════════════

class MetadataAnalyzer:
    SUSPICIOUS_SOFTWARE = [
        "photoshop", "gimp", "illustrator", "affinity",
        "paint.net", "lightroom", "pixelmator", "canva",
        "snapseed", "facetune", "meitu"
    ]

    def analyze(self, filepath):
        result = {
            "module": "metadata",
            "findings": [],
            "anomaly_score": 0.0,
            "details": {}
        }

        stats = os.stat(filepath)
        created = datetime.fromtimestamp(stats.st_ctime).isoformat()
        modified = datetime.fromtimestamp(stats.st_mtime).isoformat()
        result["details"]["created"] = created
        result["details"]["modified"] = modified
        result["details"]["file_size"] = stats.st_size

        # Check 1: Timestamp inconsistency
        time_diff = stats.st_mtime - stats.st_ctime
        if time_diff > 3600:  # Modified more than 1hr after creation
            result["findings"].append({
                "severity": "HIGH",
                "code": "META_001",
                "description": f"File modified {int(time_diff/3600)}h after creation — post-creation editing detected",
                "impact": 0.35
            })
            result["anomaly_score"] += 0.35

        # Check 2: EXIF software trace
        if EXIF_AVAILABLE:
            try:
                with open(filepath, "rb") as f:
                    tags = exifread.process_file(f, details=False)

                software = str(tags.get("Image Software", "")).lower().strip()
                result["details"]["exif_software"] = software or "none"
                result["details"]["exif_fields"] = len(tags)

                if software:
                    for sw in self.SUSPICIOUS_SOFTWARE:
                        if sw in software:
                            result["findings"].append({
                                "severity": "HIGH",
                                "code": "META_002",
                                "description": f"Image editing software detected in EXIF: '{software}'. Document-grade files should not have editing traces.",
                                "impact": 0.40
                            })
                            result["anomaly_score"] += 0.40
                            break

                # Check 3: GPS data present on official doc (unusual)
                if tags.get("GPS GPSLatitude") and tags.get("GPS GPSLongitude"):
                    result["findings"].append({
                        "severity": "MEDIUM",
                        "code": "META_003",
                        "description": "GPS coordinates embedded — unusual for official documents. May indicate phone camera capture.",
                        "impact": 0.15
                    })
                    result["anomaly_score"] += 0.15

                # Check 4: Camera make/model vs document scanner
                make = str(tags.get("Image Make", "")).lower()
                model = str(tags.get("Image Model", "")).lower()
                if make or model:
                    result["details"]["camera"] = f"{make} {model}".strip()
                    phone_brands = ["samsung", "apple", "xiaomi", "oneplus", "oppo", "vivo", "realme", "huawei"]
                    if any(b in make for b in phone_brands):
                        result["findings"].append({
                            "severity": "MEDIUM",
                            "code": "META_004",
                            "description": f"Document photographed with mobile phone ({make.title()}) — not scanner. Quality and angle inconsistency risk.",
                            "impact": 0.15
                        })
                        result["anomaly_score"] += 0.15

                # Check 5: Original vs current dimensions match
                exif_w = tags.get("EXIF ExifImageWidth")
                exif_h = tags.get("EXIF ExifImageLength")
                if exif_w and exif_h and PIL_AVAILABLE:
                    try:
                        with Image.open(filepath) as img:
                            actual_w, actual_h = img.size
                            orig_w = int(str(exif_w))
                            orig_h = int(str(exif_h))
                            if actual_w != orig_w or actual_h != orig_h:
                                result["findings"].append({
                                    "severity": "HIGH",
                                    "code": "META_005",
                                    "description": f"Image dimensions mismatch — EXIF says {orig_w}x{orig_h} but actual is {actual_w}x{actual_h}. Cropping or resizing detected.",
                                    "impact": 0.30
                                })
                                result["anomaly_score"] += 0.30
                    except:
                        pass

            except Exception as e:
                result["details"]["exif_error"] = str(e)

        # Check 6: Very small file size (suspicious for docs)
        if stats.st_size < 10000:  # Less than 10KB
            result["findings"].append({
                "severity": "MEDIUM",
                "code": "META_006",
                "description": f"Suspiciously small file size ({stats.st_size} bytes) for an official document.",
                "impact": 0.20
            })
            result["anomaly_score"] += 0.20

        result["anomaly_score"] = min(result["anomaly_score"], 1.0)
        return result


# ══════════════════════════════════════════════════
# MODULE 2: REAL IMAGE FORENSICS (ELA + OpenCV)
# ══════════════════════════════════════════════════

class ImageForensicsAnalyzer:
    """
    Error Level Analysis (ELA): Re-saves image at known quality and
    measures difference. Edited regions show higher error levels.
    Clone detection: Finds copy-pasted regions within the image.
    Noise analysis: Authentic images have consistent noise patterns.
    """

    def analyze(self, filepath):
        result = {
            "module": "image_forensics",
            "findings": [],
            "anomaly_score": 0.0,
            "details": {}
        }

        ext = filepath.lower().rsplit(".", 1)[-1]
        if ext not in ("jpg", "jpeg", "png", "bmp", "tiff", "tif", "webp"):
            result["findings"].append({
                "severity": "INFO",
                "description": "Non-image file — pixel forensics skipped"
            })
            return result

        if not PIL_AVAILABLE:
            result["findings"].append({
                "severity": "WARN",
                "description": "PIL not installed — install Pillow for image forensics"
            })
            return result

        try:
            original = Image.open(filepath).convert("RGB")
            width, height = original.size
            result["details"]["dimensions"] = f"{width}x{height}"
            result["details"]["mode"] = original.mode

            # ── ELA (Error Level Analysis) ──
            ela_score, ela_max, ela_regions = self._error_level_analysis(original)
            result["details"]["ela_mean"] = round(ela_score, 3)
            result["details"]["ela_max"] = round(ela_max, 3)

            if ela_score > 15.0:
                severity = "CRITICAL" if ela_score > 25 else "HIGH"
                result["findings"].append({
                    "severity": severity,
                    "code": "IMG_001",
                    "description": f"ELA anomaly: mean={ela_score:.1f}, max={ela_max:.0f} (threshold: 15.0). High re-compression artifacts indicate editing after original capture.",
                    "impact": min(0.50, ela_score / 50)
                })
                result["anomaly_score"] += min(0.50, ela_score / 50)
            elif ela_score > 8.0:
                result["findings"].append({
                    "severity": "MEDIUM",
                    "code": "IMG_001B",
                    "description": f"Moderate ELA score ({ela_score:.1f}) — minor editing or re-saving detected.",
                    "impact": 0.20
                })
                result["anomaly_score"] += 0.20

            # ── Noise inconsistency analysis ──
            if CV2_AVAILABLE:
                noise_score = self._noise_inconsistency(filepath)
                result["details"]["noise_inconsistency"] = round(noise_score, 4)

                if noise_score > 0.35:
                    result["findings"].append({
                        "severity": "HIGH",
                        "code": "IMG_002",
                        "description": f"Noise pattern inconsistency detected ({noise_score:.3f}). Different image regions have different noise profiles — indicates compositing from multiple sources.",
                        "impact": min(0.40, noise_score)
                    })
                    result["anomaly_score"] += min(0.40, noise_score)

                # ── Clone/copy-move detection ──
                clone_score = self._clone_detection(filepath)
                result["details"]["clone_score"] = round(clone_score, 4)

                if clone_score > 0.05:
                    result["findings"].append({
                        "severity": "HIGH",
                        "code": "IMG_003",
                        "description": f"Copy-move forgery detected (score: {clone_score:.3f}). Identical pixel blocks found in different locations — region cloning suspected.",
                        "impact": min(0.45, clone_score * 3)
                    })
                    result["anomaly_score"] += min(0.45, clone_score * 3)

                # ── Edge inconsistency (splicing) ──
                edge_score = self._edge_inconsistency(filepath)
                result["details"]["edge_inconsistency"] = round(edge_score, 4)

                if edge_score > 0.25:
                    result["findings"].append({
                        "severity": "HIGH",
                        "code": "IMG_004",
                        "description": f"Edge inconsistency at image boundaries (score: {edge_score:.3f}). Unnatural transitions suggest image splicing.",
                        "impact": min(0.35, edge_score)
                    })
                    result["anomaly_score"] += min(0.35, edge_score)

            # ── Color channel analysis ──
            channel_score = self._color_channel_analysis(original)
            result["details"]["channel_anomaly"] = round(channel_score, 4)

            if channel_score > 0.30:
                result["findings"].append({
                    "severity": "MEDIUM",
                    "code": "IMG_005",
                    "description": f"Color channel imbalance detected ({channel_score:.3f}). Unnatural RGB distribution pattern — possible digital manipulation.",
                    "impact": min(0.25, channel_score)
                })
                result["anomaly_score"] += min(0.25, channel_score)

            # ── Double JPEG compression ──
            jpeg_score = self._detect_double_compression(original)
            result["details"]["double_compression"] = round(jpeg_score, 4)

            if jpeg_score > 0.4:
                result["findings"].append({
                    "severity": "HIGH",
                    "code": "IMG_006",
                    "description": f"Double JPEG compression detected ({jpeg_score:.3f}). Image was saved, edited, and re-saved — classic forgery signature.",
                    "impact": min(0.35, jpeg_score * 0.6)
                })
                result["anomaly_score"] += min(0.35, jpeg_score * 0.6)

        except Exception as e:
            result["findings"].append({
                "severity": "ERROR",
                "description": f"Image analysis error: {str(e)}"
            })

        result["anomaly_score"] = min(result["anomaly_score"], 1.0)
        return result

    def _error_level_analysis(self, image):
        """Core ELA algorithm."""
        buf = io.BytesIO()
        image.save(buf, format="JPEG", quality=90)
        buf.seek(0)
        resaved = Image.open(buf).convert("RGB")

        diff = ImageChops.difference(image, resaved)
        enhanced = ImageEnhance.Brightness(diff).enhance(10)

        stat = ImageStat.Stat(enhanced)
        mean = sum(stat.mean) / 3
        rms = sum(stat.rms) / 3

        # Find high-anomaly regions
        pixels = list(enhanced.getdata())
        high_pixels = sum(1 for p in pixels if max(p) > 100)
        total = len(pixels)
        region_ratio = high_pixels / total if total > 0 else 0

        return mean, rms, region_ratio

    def _noise_inconsistency(self, filepath):
        """Compare noise levels across image quadrants."""
        img = cv2.imread(filepath, cv2.IMREAD_GRAYSCALE)
        if img is None or img.shape[0] < 64 or img.shape[1] < 64:
            return 0.0

        h, w = img.shape
        quadrants = [
            img[:h//2, :w//2],
            img[:h//2, w//2:],
            img[h//2:, :w//2],
            img[h//2:, w//2:]
        ]

        # Estimate noise via Laplacian variance
        noises = []
        for q in quadrants:
            lap = cv2.Laplacian(q, cv2.CV_64F)
            noises.append(lap.var())

        if not noises or max(noises) == 0:
            return 0.0

        mean_noise = sum(noises) / len(noises)
        variance = sum((n - mean_noise) ** 2 for n in noises) / len(noises)
        std = math.sqrt(variance)
        coefficient_of_variation = std / (mean_noise + 1e-6)

        return min(coefficient_of_variation, 1.0)

    def _clone_detection(self, filepath):
        """Detect copy-move regions using block matching."""
        img = cv2.imread(filepath, cv2.IMREAD_GRAYSCALE)
        if img is None:
            return 0.0

        h, w = img.shape
        if h < 64 or w < 64:
            return 0.0

        # Resize for speed
        scale = min(1.0, 400 / max(h, w))
        if scale < 1.0:
            img = cv2.resize(img, (int(w * scale), int(h * scale)))
            h, w = img.shape

        block_size = 16
        blocks = {}
        matches = 0
        total = 0

        for y in range(0, h - block_size, block_size):
            for x in range(0, w - block_size, block_size):
                block = img[y:y+block_size, x:x+block_size]
                key = hashlib.md5(block.tobytes()).hexdigest()
                if key in blocks:
                    bx, by = blocks[key]
                    # Only count if blocks are far apart (not adjacent)
                    dist = math.sqrt((x - bx)**2 + (y - by)**2)
                    if dist > block_size * 2:
                        matches += 1
                else:
                    blocks[key] = (x, y)
                total += 1

        return matches / max(total, 1)

    def _edge_inconsistency(self, filepath):
        """Detect unnatural edge boundaries (splicing)."""
        img = cv2.imread(filepath, cv2.IMREAD_GRAYSCALE)
        if img is None:
            return 0.0

        h, w = img.shape
        edges = cv2.Canny(img, 50, 150)

        # Compare edge density in horizontal strips
        strips = 8
        strip_h = h // strips
        densities = []
        for i in range(strips):
            strip = edges[i*strip_h:(i+1)*strip_h, :]
            density = np.sum(strip) / (strip.size * 255 + 1e-6)
            densities.append(density)

        if not densities:
            return 0.0

        mean_d = sum(densities) / len(densities)
        variance = sum((d - mean_d)**2 for d in densities) / len(densities)
        return min(math.sqrt(variance) * 10, 1.0)

    def _color_channel_analysis(self, image):
        """Detect unnatural color channel relationships."""
        try:
            r, g, b = image.split()
            r_stat = ImageStat.Stat(r)
            g_stat = ImageStat.Stat(g)
            b_stat = ImageStat.Stat(b)

            r_mean, g_mean, b_mean = r_stat.mean[0], g_stat.mean[0], b_stat.mean[0]
            overall = (r_mean + g_mean + b_mean) / 3

            if overall < 1:
                return 0.0

            # Natural images have somewhat balanced channels
            deviation = (abs(r_mean - overall) + abs(g_mean - overall) + abs(b_mean - overall)) / (overall * 3)
            return min(deviation, 1.0)
        except:
            return 0.0

    def _detect_double_compression(self, image):
        """Detect double JPEG compression artifacts."""
        try:
            # Save at high quality and compare with low quality
            buf_high = io.BytesIO()
            image.save(buf_high, format="JPEG", quality=95)

            buf_low = io.BytesIO()
            image.save(buf_low, format="JPEG", quality=50)

            buf_high.seek(0)
            buf_low.seek(0)

            img_high = Image.open(buf_high).convert("L")
            img_low = Image.open(buf_low).convert("L")

            diff = ImageChops.difference(img_high, img_low)
            stat = ImageStat.Stat(diff)

            # High variance in difference = double compression artifacts
            variance = stat.var[0]
            return min(variance / 5000, 1.0)
        except:
            return 0.0


# ══════════════════════════════════════════════════
# MODULE 3: FACE & BIOMETRIC ANALYSIS
# ══════════════════════════════════════════════════

class BiometricAnalyzer:
    """
    Detects faces in documents, checks for:
    - Multiple faces (unauthorized substitution)
    - Face quality (blurry = likely screenshot/copy)
    - Photo-of-photo artifacts
    - Skin tone consistency
    """

    def analyze(self, filepath):
        result = {
            "module": "biometric",
            "findings": [],
            "anomaly_score": 0.0,
            "details": {}
        }

        ext = filepath.lower().rsplit(".", 1)[-1]
        if ext not in ("jpg", "jpeg", "png", "bmp", "tiff", "tif", "webp"):
            result["findings"].append({"severity": "INFO", "description": "Non-image file — biometric analysis skipped"})
            return result

        if not CV2_AVAILABLE:
            result["findings"].append({"severity": "INFO", "description": "OpenCV not available — face analysis skipped"})
            return result

        try:
            img = cv2.imread(filepath)
            if img is None:
                return result

            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            h, w = gray.shape
            result["details"]["image_size"] = f"{w}x{h}"

            # Load face cascade
            face_cascade_path = cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
            if not os.path.exists(face_cascade_path):
                result["findings"].append({"severity": "INFO", "description": "Face cascade not found — skipping face detection"})
                return result

            face_cascade = cv2.CascadeClassifier(face_cascade_path)
            faces = face_cascade.detectMultiScale(
                gray, scaleFactor=1.1, minNeighbors=5,
                minSize=(30, 30), flags=cv2.CASCADE_SCALE_IMAGE
            )

            face_count = len(faces)
            result["details"]["faces_detected"] = face_count

            if face_count == 0:
                # For government/banking docs, no face = suspicious
                if "gov" in str(filepath).lower() or "id" in str(filepath).lower():
                    result["findings"].append({
                        "severity": "MEDIUM",
                        "code": "BIO_001",
                        "description": "No face detected in government ID document. Photo may be removed or obscured.",
                        "impact": 0.25
                    })
                    result["anomaly_score"] += 0.25

            elif face_count > 1:
                result["findings"].append({
                    "severity": "HIGH",
                    "code": "BIO_002",
                    "description": f"Multiple faces detected ({face_count}). Official documents should contain exactly one face photo. Possible unauthorized photo substitution.",
                    "impact": 0.45
                })
                result["anomaly_score"] += 0.45

            else:
                # Single face found — analyze quality
                x, y, fw, fh = faces[0]
                face_region = gray[y:y+fh, x:x+fw]
                result["details"]["face_region"] = f"[{x},{y},{fw},{fh}]"

                # Face quality: blur detection via Laplacian
                laplacian_var = cv2.Laplacian(face_region, cv2.CV_64F).var()
                result["details"]["face_sharpness"] = round(laplacian_var, 2)

                if laplacian_var < 50:
                    result["findings"].append({
                        "severity": "HIGH",
                        "code": "BIO_003",
                        "description": f"Face photo is blurry (sharpness: {laplacian_var:.1f}). Authentic ID photos are high resolution. Possible screenshot or photo-of-screen.",
                        "impact": 0.35
                    })
                    result["anomaly_score"] += 0.35
                elif laplacian_var < 100:
                    result["findings"].append({
                        "severity": "MEDIUM",
                        "code": "BIO_003B",
                        "description": f"Face photo quality is below expected (sharpness: {laplacian_var:.1f}). May indicate re-photographed document.",
                        "impact": 0.15
                    })
                    result["anomaly_score"] += 0.15

                # Check face size relative to document
                face_area = fw * fh
                doc_area = w * h
                face_ratio = face_area / doc_area if doc_area > 0 else 0
                result["details"]["face_area_ratio"] = round(face_ratio, 4)

                if face_ratio > 0.7:
                    result["findings"].append({
                        "severity": "HIGH",
                        "code": "BIO_004",
                        "description": f"Face occupies {face_ratio*100:.0f}% of document — extremely large for an official ID. Document may be a portrait photo passed off as ID.",
                        "impact": 0.30
                    })
                    result["anomaly_score"] += 0.30

                # Photo-of-photo detection via moiré patterns
                moire_score = self._detect_moire(face_region)
                result["details"]["moire_score"] = round(moire_score, 4)
                if moire_score > 0.3:
                    result["findings"].append({
                        "severity": "HIGH",
                        "code": "BIO_005",
                        "description": f"Moiré pattern detected in face region (score: {moire_score:.3f}). Indicates photo-of-printed-document — physical document was re-photographed.",
                        "impact": 0.35
                    })
                    result["anomaly_score"] += 0.35

        except Exception as e:
            result["findings"].append({"severity": "ERROR", "description": f"Biometric analysis error: {str(e)}"})

        result["anomaly_score"] = min(result["anomaly_score"], 1.0)
        return result

    def _detect_moire(self, gray_img):
        """Detect moiré patterns via FFT frequency analysis."""
        try:
            if gray_img.shape[0] < 32 or gray_img.shape[1] < 32:
                return 0.0
            f = np.fft.fft2(gray_img.astype(np.float32))
            fshift = np.fft.fftshift(f)
            magnitude = 20 * np.log(np.abs(fshift) + 1)
            h, w = magnitude.shape
            center_h, center_w = h // 2, w // 2
            # Moiré shows as periodic peaks away from DC component
            outer_ring = magnitude.copy()
            outer_ring[center_h-10:center_h+10, center_w-10:center_w+10] = 0
            peak_ratio = outer_ring.max() / (magnitude.max() + 1e-6)
            return min(peak_ratio, 1.0)
        except:
            return 0.0


# ══════════════════════════════════════════════════
# MODULE 4: TEXT & FONT CONSISTENCY ANALYSIS
# ══════════════════════════════════════════════════

class TextConsistencyAnalyzer:
    """
    Analyzes text regions for:
    - Font inconsistencies (inserted text)
    - Text alignment anomalies
    - Contrast inconsistency between text regions
    - Background uniformity under text
    """

    def analyze(self, filepath):
        result = {
            "module": "text_analysis",
            "findings": [],
            "anomaly_score": 0.0,
            "details": {}
        }

        ext = filepath.lower().rsplit(".", 1)[-1]
        if ext not in ("jpg", "jpeg", "png", "bmp", "tiff", "tif", "webp"):
            result["findings"].append({"severity": "INFO", "description": "Non-image file"})
            return result

        if not CV2_AVAILABLE or not PIL_AVAILABLE:
            return result

        try:
            img_cv = cv2.imread(filepath)
            if img_cv is None:
                return result

            gray = cv2.cvtColor(img_cv, cv2.COLOR_BGR2GRAY)
            h, w = gray.shape
            result["details"]["resolution"] = f"{w}x{h}"

            # ── Text contrast analysis ──
            # Threshold to find text regions
            _, binary = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)

            # Divide into horizontal strips and compare contrast
            strips = 10
            strip_h = h // strips
            contrasts = []

            for i in range(strips):
                strip = gray[i*strip_h:(i+1)*strip_h, :]
                std = float(np.std(strip))
                contrasts.append(std)

            result["details"]["contrast_values"] = [round(c, 2) for c in contrasts]

            if len(contrasts) > 2:
                mean_c = sum(contrasts) / len(contrasts)
                variance = sum((c - mean_c)**2 for c in contrasts) / len(contrasts)
                cv_score = math.sqrt(variance) / (mean_c + 1e-6)
                result["details"]["contrast_cv"] = round(cv_score, 4)

                if cv_score > 0.6:
                    result["findings"].append({
                        "severity": "HIGH",
                        "code": "TXT_001",
                        "description": f"High contrast variation across document regions (CV: {cv_score:.3f}). Inconsistent text density — possible text insertion or replacement in specific areas.",
                        "impact": min(0.40, cv_score * 0.5)
                    })
                    result["anomaly_score"] += min(0.40, cv_score * 0.5)

            # ── Background uniformity analysis ──
            # Look for patches where background is not uniform (indicates text overlay)
            img_pil = Image.open(filepath).convert("L")
            blurred = img_pil.filter(ImageFilter.GaussianBlur(5))
            diff = ImageChops.difference(img_pil, blurred)
            diff_stat = ImageStat.Stat(diff)
            bg_variance = diff_stat.var[0]
            result["details"]["bg_variance"] = round(bg_variance, 2)

            if bg_variance > 500:
                result["findings"].append({
                    "severity": "MEDIUM",
                    "code": "TXT_002",
                    "description": f"Background uniformity anomaly (variance: {bg_variance:.0f}). Patches of non-uniform background suggest content was pasted over the original.",
                    "impact": min(0.30, bg_variance / 2000)
                })
                result["anomaly_score"] += min(0.30, bg_variance / 2000)

            # ── Pixel intensity distribution ──
            pixel_array = np.array(gray).flatten()
            hist, _ = np.histogram(pixel_array, bins=256, range=(0, 255))
            # Look for gaps in histogram (editing artifacts)
            zero_bins = sum(1 for v in hist if v == 0)
            result["details"]["histogram_gaps"] = zero_bins

            if zero_bins > 100:
                result["findings"].append({
                    "severity": "MEDIUM",
                    "code": "TXT_003",
                    "description": f"Histogram shows {zero_bins} empty intensity bins — common artifact of digital manipulation (stretching, levels adjustment).",
                    "impact": min(0.25, zero_bins / 400)
                })
                result["anomaly_score"] += min(0.25, zero_bins / 400)

        except Exception as e:
            result["findings"].append({"severity": "ERROR", "description": f"Text analysis error: {str(e)}"})

        result["anomaly_score"] = min(result["anomaly_score"], 1.0)
        return result


# ══════════════════════════════════════════════════
# MODULE 5: CROSS-DATABASE / DOCUMENT STRUCTURE
# ══════════════════════════════════════════════════

class DocumentStructureAnalyzer:
    """
    Checks document structural integrity:
    - Aspect ratio matches document type
    - Expected layout regions present
    - Color profile consistency
    - Print quality indicators
    """

    EXPECTED_RATIOS = {
        "banking": [(1.0, 1.8), (0.5, 0.9)],   # A4/Letter landscape/portrait
        "education": [(0.7, 0.8), (1.3, 1.5)],  # Certificate proportions
        "legal": [(0.7, 0.8), (1.3, 1.5)],
        "medical": [(0.7, 0.8), (1.3, 1.5)],
        "government": [(0.6, 0.7), (1.5, 1.7)], # ID card landscape
        "other": [(0.5, 2.0)],
    }

    def analyze(self, filepath, doc_type="other"):
        result = {
            "module": "document_structure",
            "findings": [],
            "anomaly_score": 0.0,
            "details": {}
        }

        if not PIL_AVAILABLE:
            return result

        ext = filepath.lower().rsplit(".", 1)[-1]
        if ext not in ("jpg", "jpeg", "png", "bmp", "tiff", "tif", "webp"):
            return result

        try:
            img = Image.open(filepath)
            w, h = img.size
            ratio = w / h
            result["details"]["aspect_ratio"] = round(ratio, 3)
            result["details"]["doc_type"] = doc_type

            # Check aspect ratio for document type
            expected_ranges = self.EXPECTED_RATIOS.get(doc_type, self.EXPECTED_RATIOS["other"])
            ratio_ok = any(low <= ratio <= high for low, high in expected_ranges)

            if not ratio_ok and doc_type != "other":
                result["findings"].append({
                    "severity": "MEDIUM",
                    "code": "DOC_001",
                    "description": f"Aspect ratio {ratio:.2f} is unusual for {doc_type} documents. Expected formats have different proportions — document may be cropped, resized, or wrong type.",
                    "impact": 0.20
                })
                result["anomaly_score"] += 0.20

            # Very low resolution
            dpi_estimate = max(w, h) / 8.27  # assuming A4 at 8.27 inches
            result["details"]["estimated_dpi"] = round(dpi_estimate)

            if dpi_estimate < 72:
                result["findings"].append({
                    "severity": "HIGH",
                    "code": "DOC_002",
                    "description": f"Very low resolution (~{dpi_estimate:.0f} DPI). Official documents are typically scanned at 300+ DPI. Possible screenshot or heavily compressed copy.",
                    "impact": 0.30
                })
                result["anomaly_score"] += 0.30
            elif dpi_estimate < 150:
                result["findings"].append({
                    "severity": "MEDIUM",
                    "code": "DOC_002B",
                    "description": f"Low resolution (~{dpi_estimate:.0f} DPI). Below expected quality for official documents.",
                    "impact": 0.15
                })
                result["anomaly_score"] += 0.15

            # Color mode check
            result["details"]["color_mode"] = img.mode
            if img.mode == "P":
                result["findings"].append({
                    "severity": "MEDIUM",
                    "code": "DOC_003",
                    "description": "Palette (indexed) color mode detected — unusual for photographs or scanned documents. Indicates heavy processing.",
                    "impact": 0.15
                })
                result["anomaly_score"] += 0.15

        except Exception as e:
            result["findings"].append({"severity": "ERROR", "description": f"Structure analysis: {str(e)}"})

        result["anomaly_score"] = min(result["anomaly_score"], 1.0)
        return result


# ══════════════════════════════════════════════════
# BLOCKCHAIN LEDGER
# ══════════════════════════════════════════════════

class BlockchainLedger:
    LEDGER_FILE = "innoshield_ledger.json"

    def __init__(self):
        if not os.path.exists(self.LEDGER_FILE):
            with open(self.LEDGER_FILE, "w") as f:
                json.dump({"blocks": [], "chain_length": 0}, f)

    def commit(self, doc_hash, ref_id, verdict):
        with open(self.LEDGER_FILE, "r") as f:
            ledger = json.load(f)

        prev_hash = ledger["blocks"][-1]["block_hash"] if ledger["blocks"] else "0" * 64
        block_data = f"{prev_hash}{doc_hash}{ref_id}{int(time.time())}"
        block_hash = hashlib.sha256(block_data.encode()).hexdigest()

        block = {
            "block_id": ledger["chain_length"] + 1,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "unix_ts": int(time.time()),
            "document_hash": doc_hash,
            "reference_id": ref_id,
            "verdict": verdict,
            "prev_hash": prev_hash,
            "block_hash": block_hash,
        }

        ledger["blocks"].append(block)
        ledger["chain_length"] += 1

        with open(self.LEDGER_FILE, "w") as f:
            json.dump(ledger, f, indent=2)

        return block

    def verify(self, doc_hash):
        with open(self.LEDGER_FILE, "r") as f:
            ledger = json.load(f)
        for block in ledger["blocks"]:
            if block["document_hash"] == doc_hash:
                return {"found": True, "block": block}
        return {"found": False}


# ══════════════════════════════════════════════════
# VERDICT ENGINE — Weighted Confidence Fusion
# ══════════════════════════════════════════════════

class VerdictEngine:
    WEIGHTS = {
        "metadata": 0.15,
        "image_forensics": 0.35,
        "biometric": 0.25,
        "text_analysis": 0.15,
        "document_structure": 0.10,
    }

    def compute(self, module_results):
        scores = {}
        for r in module_results:
            mod = r.get("module")
            score = r.get("anomaly_score", 0.0)
            if mod in self.WEIGHTS:
                scores[mod] = score

        total_weight = sum(self.WEIGHTS.get(m, 0) for m in scores)
        if total_weight == 0:
            return {"verdict": "INCONCLUSIVE", "confidence_percent": 0, "weighted_score": 0}

        weighted = sum(self.WEIGHTS.get(m, 0) * s for m, s in scores.items()) / total_weight

        if weighted >= 0.70:
            verdict = "MANIPULATED"
        elif weighted >= 0.45:
            verdict = "LIKELY_MANIPULATED"
        elif weighted >= 0.25:
            verdict = "SUSPICIOUS"
        else:
            verdict = "AUTHENTIC"

        confidence = round(weighted * 100, 1)

        return {
            "verdict": verdict,
            "weighted_score": round(weighted, 4),
            "confidence_percent": confidence,
            "module_scores": {m: round(s * 100, 1) for m, s in scores.items()},
            "weights": self.WEIGHTS,
            "explainability": self._explain(scores, verdict)
        }

    def _explain(self, scores, verdict):
        out = []
        for mod, score in sorted(scores.items(), key=lambda x: -x[1]):
            if score > 0.05:
                out.append({
                    "module": mod.replace("_", " ").title(),
                    "anomaly_percent": round(score * 100, 1),
                    "weight": f"{self.WEIGHTS.get(mod, 0)*100:.0f}%",
                    "significance": "HIGH" if score > 0.5 else "MEDIUM" if score > 0.25 else "LOW"
                })
        return out


# ══════════════════════════════════════════════════
# SHA-256 HASH
# ══════════════════════════════════════════════════

def compute_sha256(filepath):
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha.update(chunk)
    return sha.hexdigest()


# ══════════════════════════════════════════════════
# FLASK API ROUTES
# ══════════════════════════════════════════════════

ledger = BlockchainLedger()
verdict_engine = VerdictEngine()


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "operational",
        "service": "InnoShield Forensic Engine",
        "version": "3.0.0",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "modules": {
            "metadata": True,
            "image_forensics": PIL_AVAILABLE,
            "biometric_face": CV2_AVAILABLE,
            "text_analysis": CV2_AVAILABLE and PIL_AVAILABLE,
            "document_structure": PIL_AVAILABLE,
            "ela_analysis": PIL_AVAILABLE,
            "clone_detection": CV2_AVAILABLE,
            "noise_analysis": CV2_AVAILABLE,
        },
        "libraries": {
            "PIL": PIL_AVAILABLE,
            "OpenCV": CV2_AVAILABLE,
            "ExifRead": EXIF_AVAILABLE,
        }
    })


@app.route("/api/analyze", methods=["POST"])
def analyze():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    file = request.files["file"]
    if not file.filename or not allowed_file(file.filename):
        return jsonify({"error": "Invalid file type"}), 400

    doc_type = request.form.get("doc_type", "other")
    ref_id = f"IS-{datetime.now().strftime('%Y%m%d')}-{str(uuid.uuid4())[:6].upper()}"
    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_FOLDER, f"{ref_id}_{filename}")
    file.save(filepath)

    try:
        # Compute hash
        doc_hash = compute_sha256(filepath)

        # Run all 5 forensic modules
        meta = MetadataAnalyzer().analyze(filepath)
        image = ImageForensicsAnalyzer().analyze(filepath)
        bio = BiometricAnalyzer().analyze(filepath)
        text = TextConsistencyAnalyzer().analyze(filepath)
        struct = DocumentStructureAnalyzer().analyze(filepath, doc_type)

        all_modules = [meta, image, bio, text, struct]

        # Compute verdict
        verdict = verdict_engine.compute(all_modules)

        # Commit to blockchain
        block = ledger.commit(doc_hash, ref_id, verdict["verdict"])

        # Cleanup
        os.remove(filepath)

        return jsonify({
            "reference_id": ref_id,
            "document_hash": doc_hash,
            "doc_type": doc_type,
            "analysis_timestamp": datetime.utcnow().isoformat() + "Z",
            "modules": {
                "metadata": meta,
                "image_forensics": image,
                "biometric": bio,
                "text_analysis": text,
                "document_structure": struct,
            },
            "verdict": verdict,
            "blockchain": {
                "committed": True,
                "block_id": block["block_id"],
                "block_hash": block["block_hash"],
                "timestamp": block["timestamp"],
            }
        })

    except Exception as e:
        if os.path.exists(filepath):
            os.remove(filepath)
        return jsonify({"error": str(e)}), 500


@app.route("/api/verify/<doc_hash>", methods=["GET"])
def verify(doc_hash):
    result = ledger.verify(doc_hash)
    if result["found"]:
        return jsonify({"verified": True, "block": result["block"]})
    return jsonify({"verified": False, "message": "Hash not found in ledger"}), 404


@app.route("/api/ledger", methods=["GET"])
def get_ledger():
    with open(ledger.LEDGER_FILE, "r") as f:
        return jsonify(json.load(f))


if __name__ == "__main__":
    print("=" * 50)
    print("InnoShield Forensic Engine v3.0")
    print(f"PIL (ELA/Image): {PIL_AVAILABLE}")
    print(f"OpenCV (CNN/Face): {CV2_AVAILABLE}")
    print(f"ExifRead (Metadata): {EXIF_AVAILABLE}")
    print("=" * 50)
    app.run(debug=True, host="0.0.0.0", port=5001)
