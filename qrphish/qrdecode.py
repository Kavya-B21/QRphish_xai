import cv2

def decode_qr(image_path: str):
    """Decode one or multiple QR codes from an image using OpenCV."""
    img = cv2.imread(image_path)
    detector = cv2.QRCodeDetector()

    try:
        retval, decoded_info, points, _ = detector.detectAndDecodeMulti(img)
        if retval and decoded_info:
            return [d for d in decoded_info if d]  # filter empty strings
    except Exception:
        pass

    data, points, _ = detector.detectAndDecode(img)
    if data:
        return [data]

    return []
