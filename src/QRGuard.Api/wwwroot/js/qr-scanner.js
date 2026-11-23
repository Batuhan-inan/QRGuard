async function decodeCanvas(canvas) {
  if ("BarcodeDetector" in window) {
    try {
      const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
      const barcodes = await detector.detect(canvas);
      if (barcodes.length > 0 && barcodes[0].rawValue) {
        return barcodes[0].rawValue;
      }
    } catch {
      // BarcodeDetector desteklenmiyor veya görüntüde yakalayamadı; jsQR yedeğine düş.
    }
  }

  if (typeof window.jsQR === "function") {
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const decoded = window.jsQR(imageData.data, imageData.width, imageData.height);
    if (decoded && decoded.data) {
      return decoded.data;
    }
  }

  return null;
}

export async function decodeImageFile(file) {
  if (!file) {
    throw new Error("Lütfen bir görsel dosyası seçin.");
  }

  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true });

  if ("createImageBitmap" in window) {
    const bitmap = await createImageBitmap(file);
    try {
      canvas.width = bitmap.width;
      canvas.height = bitmap.height;
      ctx.drawImage(bitmap, 0, 0);
    } finally {
      bitmap.close();
    }
  } else {
    const objectUrl = URL.createObjectURL(file);
    try {
      const img = await new Promise((resolve, reject) => {
        const el = new Image();
        el.onload = () => resolve(el);
        el.onerror = () => reject(new Error("Görsel dosyası yüklenemedi."));
        el.src = objectUrl;
      });
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      ctx.drawImage(img, 0, 0);
    } finally {
      URL.revokeObjectURL(objectUrl);
    }
  }

  const decoded = await decodeCanvas(canvas);
  if (!decoded) {
    if (!("BarcodeDetector" in window) && typeof window.jsQR !== "function") {
      throw new Error("Tarayıcı QR çözücüsü (BarcodeDetector / jsQR) yüklenemedi.");
    }
    throw new Error("Seçilen görselde geçerli bir QR kod bulunamadı.");
  }

  return decoded;
}

export class CameraQrScanner {
  constructor() {
    this._stream = null;
    this._running = false;
    this._timerId = null;
  }

  async start(videoElement, onDecoded, onError) {
    this.stop();

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      throw new Error("Bu tarayıcı kamera erişimini desteklemiyor.");
    }

    this._stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: "environment" } },
      audio: false
    });

    videoElement.srcObject = this._stream;
    await videoElement.play();
    this._running = true;

    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d", { willReadFrequently: true });

    const tick = async () => {
      if (!this._running) {
        return;
      }

      try {
        if (videoElement.readyState >= 2 && videoElement.videoWidth > 0 && videoElement.videoHeight > 0) {
          canvas.width = videoElement.videoWidth;
          canvas.height = videoElement.videoHeight;
          ctx.drawImage(videoElement, 0, 0, canvas.width, canvas.height);

          const decoded = await decodeCanvas(canvas);
          if (decoded) {
            this.stop(videoElement);
            onDecoded(decoded);
            return;
          }
        }
      } catch (err) {
        this.stop(videoElement);
        onError(err);
        return;
      }

      this._timerId = window.setTimeout(tick, 220);
    };

    this._timerId = window.setTimeout(tick, 220);
  }

  stop(videoElement) {
    this._running = false;
    if (this._timerId !== null) {
      clearTimeout(this._timerId);
      this._timerId = null;
    }

    if (this._stream) {
      for (const track of this._stream.getTracks()) {
        track.stop();
      }
      this._stream = null;
    }

    if (videoElement) {
      videoElement.srcObject = null;
    }
  }
}
