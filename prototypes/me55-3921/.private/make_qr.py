from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent / 'vendor'))
import qrcode
import qrcode.image.svg

assets = Path(__file__).resolve().parents[1] / 'assets'
assets.mkdir(exist_ok=True)
for filename, payload in [('demo-qr.svg', 'me55:demo:nika-3921'), ('profile-qr.svg', 'me55:demo:alex-3921')]:
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=4)
    qr.add_data(payload)
    qr.make(fit=True)
    qr.make_image(image_factory=qrcode.image.svg.SvgPathImage).save(assets / filename)
    print(f'{filename}: {payload}')
