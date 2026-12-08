"""LangChain, LlamaIndex and Vertex AI."""

from langchain_anthropic import ChatAnthropic
from llama_index.llms.openai import OpenAI as LlamaOpenAI
from pydantic import BaseModel
from vertexai.generative_models import GenerativeModel


class Contact(BaseModel):
    name: str
    email: str
    phone: str


llm = ChatAnthropic(model="claude-sonnet-5-5", temperature=0)


def contact_from_email(body):
    finder = llm.with_structured_output(Contact)
    return finder.invoke([("system", "Pull the sender's contact details."), ("human", body)])


def answer_policy(question, documents):
    llm = LlamaOpenAI(model="gpt-5.6-terra")
    context = "\n".join(documents)
    return llm.complete(f"Answer from these documents:\n{context}\n\nQuestion: {question}").text


def caption(text):
    model = GenerativeModel(
        "gemini-3.1-pro-preview",
        system_instruction="Write a friendly caption for a customer post.",
    )
    return model.generate_content(text).text
