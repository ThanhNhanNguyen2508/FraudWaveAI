"""Download the pinned ViSoBERT Claim Frame V2 checkpoint from Hugging Face.

    uv run python scripts/download_model.py   # -> models/visobert-v2 or FW_GUARDIAN_MODEL_DIR

The predictor also downloads it automatically on first use unless FW_GUARDIAN_MODEL_DOWNLOAD=0.
"""

from fraudweave_guardian.claim_frame import download_checkpoint, model_dir_from_env

if __name__ == "__main__":
    print("saved to", download_checkpoint(model_dir_from_env()))
