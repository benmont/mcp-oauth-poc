import os

import uvicorn
from dotenv import load_dotenv

load_dotenv()

from app import create_app  # noqa: E402

if __name__ == "__main__":
    app = create_app()
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "5002")))
