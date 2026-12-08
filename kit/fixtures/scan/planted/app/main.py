"""Starts the planted app."""

from app import jobs


def main():
    jobs.nightly(["Parcel 7 is late", "Invoice 12 is wrong"])


if __name__ == "__main__":
    main()
