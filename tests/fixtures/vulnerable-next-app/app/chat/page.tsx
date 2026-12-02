"use client";

export function ChatAnswer({ completion }: { completion: string }) {
  return <div dangerouslySetInnerHTML={{ __html: completion }} />;
}