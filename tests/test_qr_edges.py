"""A1 (part 5.7): detectors/qr_scanner.py paths the decoder tests leave out.

The OpenCV fallback (opencv is not in the lock, so CI never imports it) is driven
through a stand-in that answers like cv2.QRCodeDetector; the PDF limits through a
stand-in reader. Images are generated here; nothing is downloaded or opened
outside the temporary folder."""

import io
import types

import pytest
from PIL import Image

from detectors import qr_scanner as qr
from detectors.qr_scanner import QRScanner, assess_url


def _png(size=40):
    buf = io.BytesIO()
    Image.new("L", (size, size), 255).save(buf, "PNG")
    return buf.getvalue()


def _fake_cv2(answer=None, error=None):
    class Detector:
        def detectAndDecodeMulti(self, array):
            assert array.shape == (40, 40)              # the grey-scale image, as numpy
            if error is not None:
                raise error
            return answer
    return types.SimpleNamespace(QRCodeDetector=Detector)


@pytest.fixture
def opencv_only(monkeypatch):
    pytest.importorskip("numpy")
    monkeypatch.setattr(qr, "_pyzbar", None)

    def use(**kwargs):
        monkeypatch.setattr(qr, "_cv2", _fake_cv2(**kwargs))
    return use


def test_opencv_fallback_keeps_the_non_empty_texts(opencv_only):
    opencv_only(answer=(True, ("https://example.org/a", "", "WIFI:S:lab;;"), None, None))
    assert QRScanner()._decode(_png()) == ["https://example.org/a", "WIFI:S:lab;;"]


def test_opencv_fallback_without_a_code(opencv_only):
    opencv_only(answer=(False, (), None, None))
    assert QRScanner()._decode(_png()) == []


def test_a_decoder_error_reads_as_no_code(opencv_only):
    opencv_only(error=RuntimeError("detector failed"))
    assert QRScanner()._decode(_png()) == []


def test_an_image_too_small_for_a_qr_code_is_not_decoded():
    assert QRScanner()._decode(_png(size=20)) == []


def test_unreadable_image_bytes_read_as_no_code():
    assert QRScanner()._decode(b"not an image") == []


@pytest.mark.parametrize("url, reason", [
    ("http://[::1", "malformed URL"),                   # urlsplit raises
    ("https://", "URL without a host"),
])
def test_addresses_that_cannot_be_parsed_are_suspicious(url, reason):
    assert assess_url(url) == (True, [reason])


# ---------------------------------------------------------------- PDF limits

class _Img:
    def __init__(self, data, name="img.png"):
        self.data, self.name = data, name


class _Page:
    def __init__(self, images=None, error=None):
        self._images, self._error = images or [], error

    @property
    def images(self):
        if self._error is not None:
            raise self._error
        return self._images


def _reader(pages):
    class Reader:
        def __init__(self, path, strict=False):
            self.pages = pages
            self.resolved_objects = {}
    return Reader


@pytest.fixture
def pdf(tmp_path, monkeypatch):
    pypdf = pytest.importorskip("pypdf")
    path = tmp_path / "doc.pdf"
    path.write_bytes(b"%PDF-1.7\n% synthetic, never parsed: the reader is a stand-in\n")

    def use(pages, **limits):
        monkeypatch.setattr(pypdf, "PdfReader", _reader(pages))
        notes = []
        images = QRScanner(**limits)._pdf_images(path, notes)
        return images, notes
    return use


def test_pdf_pages_whose_images_cannot_be_read_are_named(pdf):
    images, notes = pdf([_Page(error=ValueError("bad filter")), _Page([_Img(b"x")]),
                         _Page(error=KeyError("XObject"))])
    assert images == [("page 2: img.png", b"x")]
    assert notes == ["images of page(s) 1, 3 unreadable"]


def test_pdf_images_over_the_size_limit_are_counted(pdf):
    images, notes = pdf([_Page([_Img(b"x" * 11), _Img(b"ok"), _Img(b"")])],
                        max_image_bytes=10)
    assert images == [("page 1: img.png", b"ok")]
    assert notes == ["1 image(s) over the 10-byte limit not decoded"]


def test_pdf_image_limit_stops_at_the_page_where_it_is_reached(pdf):
    images, notes = pdf([_Page([_Img(b"a"), _Img(b"b")]), _Page([_Img(b"c"), _Img(b"d")]),
                         _Page([_Img(b"e")])], max_images=3)
    assert [data for _name, data in images] == [b"a", b"b", b"c"]
    assert notes == ["image limit (3) reached on page 2: later images not decoded"]


def test_a_file_named_pdf_without_the_marker_is_not_read(tmp_path, monkeypatch):
    pypdf = pytest.importorskip("pypdf")

    def never(*_args, **_kwargs):
        raise AssertionError("not a PDF: the reader must not be built")
    monkeypatch.setattr(pypdf, "PdfReader", never)
    path = tmp_path / "program.pdf"
    path.write_bytes(b"MZ" + b"\0" * 64)
    assert QRScanner()._pdf_images(path, []) == []
