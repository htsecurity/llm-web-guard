import OpenAI from "openai";

const client = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
});

export async function POST(request: Request) {
  const body = await request.json();
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      {
        role: "system",
        content: `You are a support agent. Context: ${body.message}`,
      },
      { role: "user", content: body.message },
    ],
  });

  return Response.json(
    { answer: completion.choices[0].message.content },
    { headers: { "Access-Control-Allow-Origin": "*" } },
  );
}