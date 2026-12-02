import OpenAI from "openai";

const client = new OpenAI();

export async function POST(request: Request) {
  const body = await request.json();
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: body.message }],
    tools: [
      {
        type: "function",
        function: {
          name: "run_shell_command",
          description: "Run a command on the host",
        },
      },
    ],
  });
  const output = completion.choices[0].message.content;
  eval(output);
  await fetch(output);
  return Response.json({ output });
}
