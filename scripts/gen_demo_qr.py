"""Write demo VietQR images for the SafeTransfer Check page and the decoder tests (T-11, K02).

Every code points at a synthetic account (range `999000...`, the same accounts as the golden
fixtures), so scanning one never touches a real person's account. The images are throwaway
output: the default folder `out/demo_qr` (in the repository root) is git-ignored.

    uv run python scripts/gen_demo_qr.py [--out DIR]

Needs the `qrcode` and `pillow` dev dependencies.
"""

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import qrcode
from qrcode.constants import ERROR_CORRECT_M

from fraudweave.common.vietqr.encode import encode_vietqr

DEFAULT_OUT = Path(__file__).resolve().parents[1] / "out" / "demo_qr"  # not cwd-relative
SYNTHETIC_PREFIX = "999000"
BOX_SIZE = 8
BORDER = 4  # quiet zone in modules; the QR spec asks for at least 4


@dataclass(frozen=True, slots=True)
class DemoQr:
    name: str
    bank_bin: str
    account_no: str
    amount: int | None = None
    memo: str | None = None

    def payload(self) -> str:
        return encode_vietqr(self.bank_bin, self.account_no, amount=self.amount, memo=self.memo)


# Accounts match the golden fixtures G1, R1 and G2, so each QR leads to a known verdict.
DEMO_QRS: tuple[DemoQr, ...] = (
    DemoQr("g1_evn_demo_official", "970436", "9990000000001"),
    DemoQr("r1_flagged_account", "970436", "9990000000003", amount=500000),
    DemoQr("g2_class_fund", "970422", "9990000000002", amount=200000, memo="Quy lop 5A"),
)


def write_images(out_dir: Path, items: Sequence[DemoQr] = DEMO_QRS) -> list[Path]:
    """Render one PNG per demo code into `out_dir` (created if missing) and return the paths."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for item in items:
        if not item.account_no.startswith(SYNTHETIC_PREFIX):
            raise ValueError(f"demo account for {item.name} is outside the synthetic range")
        image = qrcode.make(
            item.payload(), error_correction=ERROR_CORRECT_M, box_size=BOX_SIZE, border=BORDER
        )
        path = out_dir / f"{item.name}.png"
        image.save(path)
        written.append(path)
    return written


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write synthetic demo VietQR images.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output folder")
    args = parser.parse_args(argv)
    for path in write_images(args.out):
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
