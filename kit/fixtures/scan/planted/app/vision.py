"""Looks at a parcel photo: an image in, a label out."""

from google import genai
from google.genai import types

client = genai.Client()


def parcel_damaged(image_bytes):
    result = client.models.generate_content(
        model="gemini-3.8-flash",
        contents=[
            types.Part.from_bytes(data=image_bytes, mime_type="image/png"),
            "Is the parcel damaged? Answer yes or no.",
        ],
        config=types.GenerateContentConfig(
            response_mime_type="text/x.enum",
            response_schema={"type": "STRING", "enum": ["yes", "no"]},
        ),
    )
    return result.text
