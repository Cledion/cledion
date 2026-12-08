"""Jobs that go through the wrapper in llm.py."""

from app.llm import ask


def summarise_ticket(ticket):
    text = ask("Summarise this ticket: " + ticket)
    return text.strip()


def translate_note(note):
    return ask(f"Translate to French: {note}")


def draft_reply(order):
    reply = ask("Write a reply about order " + order["id"])
    send(reply)
    return reply


def send(text):
    print(len(text))


def nightly(tickets):
    for ticket in tickets:
        summarise_ticket(ticket)
