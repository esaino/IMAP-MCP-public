"""OCR through the macOS Vision framework. Optional: install with the `ocr` extra on a Mac."""

from __future__ import annotations

import sys


def vision_available() -> bool:
    if sys.platform != "darwin":
        return False
    try:
        import Quartz  # noqa: F401
        import Vision  # noqa: F401
    except Exception:
        return False
    return True


def ocr_png(png: bytes) -> str:
    """Recognise text in a PNG/JPEG image. Returns lines joined by newlines."""
    import Quartz
    import Vision
    from Foundation import NSData

    ns = NSData.dataWithBytes_length_(png, len(png))
    src = Quartz.CGImageSourceCreateWithData(ns, None)
    if src is None:
        return ""
    cg = Quartz.CGImageSourceCreateImageAtIndex(src, 0, None)
    if cg is None:
        return ""
    req = Vision.VNRecognizeTextRequest.alloc().init()
    req.setRecognitionLevel_(Vision.VNRequestTextRecognitionLevelAccurate)
    req.setUsesLanguageCorrection_(True)
    handler = Vision.VNImageRequestHandler.alloc().initWithCGImage_options_(cg, None)
    ok, _err = handler.performRequests_error_([req], None)
    if not ok:
        return ""
    lines = []
    for obs in req.results() or []:
        cands = obs.topCandidates_(1)
        if cands:
            lines.append(str(cands[0].string()))
    return "\n".join(lines)
