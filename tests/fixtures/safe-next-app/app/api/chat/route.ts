import OpenAI from "openai";
import { auth } from "@/lib/auth";
import { rateLimit } from "@/lib/rate-limit";

const client = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY,
  timeout: 20_000,
});

export async function POST(request: Request) {
  const session = await auth();
  if (!session) {
    return new Response("Unauthorized", { status: 401 });
  }
  await rateLimit(session.userId);

  const body = await request.json();
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    max_tokens: 300,
    messages: [
      { role: "system", content: "You are a support agent." },
      { role: "user", content: String(body.message).slice(0, 2000) },
    ],
  });

  return Response.json({ answer: completion.choices[0].message.content });
}