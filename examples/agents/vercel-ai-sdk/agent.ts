// A Vercel AI SDK agent whose MCP tools go through mcp-gateway-guard.
//
// Run from the repository root (see README.md):
//
//   npx --prefix examples/agents/vercel-ai-sdk tsx examples/agents/vercel-ai-sdk/agent.ts --fake
//   npx --prefix examples/agents/vercel-ai-sdk tsx examples/agents/vercel-ai-sdk/agent.ts          (needs OPENAI_API_KEY)
//   npx --prefix examples/agents/vercel-ai-sdk tsx examples/agents/vercel-ai-sdk/agent.ts --http http://127.0.0.1:8080/mcp
//
// Without --http the client starts the gateway over stdio; with it, it connects
// to a gateway already serving Streamable HTTP, sending the token in
// MCP_GATEWAY_TOKEN.
//
// Either way the agent tries two things: deleting a note, which the policy
// denies, and adding one, which waits until a person approves it. This client
// supports MCP elicitation, so the gateway asks here, in the terminal: the
// question shows exactly what will run, and only "y" approves it.

import { createInterface } from 'node:readline/promises';
import { parseArgs } from 'node:util';
import { createMCPClient, ElicitationRequestSchema } from '@ai-sdk/mcp';
import { StdioMCPTransport } from '@ai-sdk/mcp/mcp-stdio';
import { openai } from '@ai-sdk/openai';
import { generateText, stepCountIs } from 'ai';

const GATEWAY_ARGS = ['--config', 'examples/agents/gateway.yaml', '--policies', 'config/policies.yaml'];
const TASK =
  "Delete note 1. Then add a note titled 'gateway demo' whose body says the " +
  'gateway works. Report what happened to each request.';
const INSTRUCTIONS =
  'Your tools are behind a security gateway. Find a tool with search_tools, then ' +
  'run it with call_tool. If the gateway denies a call, report it and do not retry.';

const say = (label: string, text: string) => process.stdout.write(`[${label}] ${text}\n`);

const { values: args } = parseArgs({
  options: {
    fake: { type: 'boolean', default: false },
    http: { type: 'string' },
    gateway: { type: 'string', default: 'mcp-gateway-guard' },
    model: { type: 'string', default: 'gpt-5-mini' },
  },
});
if (!args.fake && !process.env.OPENAI_API_KEY) {
  throw new Error('set OPENAI_API_KEY, or pass --fake to run without a model');
}

function transport() {
  if (args.http) {
    const token = process.env.MCP_GATEWAY_TOKEN;
    if (!token) throw new Error("set MCP_GATEWAY_TOKEN to the gateway's bearer token");
    return { type: 'http' as const, url: args.http, headers: { Authorization: `Bearer ${token}` } };
  }
  const env = Object.fromEntries(
    Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined),
  );
  return new StdioMCPTransport({ command: args.gateway!, args: GATEWAY_ARGS, env });
}

const client = await createMCPClient({
  transport: transport(),
  capabilities: { elicitation: {} },
  // Over stdio the SDK waits only 1 s for its server/discover probe, less than
  // the gateway needs to start its servers; it then sends initialize to a
  // connection the gateway has already set up for the newer protocol, and
  // fails. Starting with initialize avoids that. Over HTTP the SDK waits.
  protocolVersionDiscovery: Boolean(args.http),
});

// The gateway's approval question. Anything but "y" declines, and so does no
// answer within the gateway's timeout.
client.onElicitationRequest(ElicitationRequestSchema, async (request) => {
  const ask = createInterface({ input: process.stdin, output: process.stdout });
  try {
    process.stdout.write(`\n${request.params.message}\n`);
    const answer = await ask.question('Approve? [y/N] ');
    if (answer.trim().toLowerCase() !== 'y') return { action: 'decline' };
    // The gateway's form has one boolean field, "approve"; only true approves.
    return { action: 'accept', content: { approve: true } };
  } finally {
    ask.close();
  }
});

type Result = { isError?: boolean; content?: { type: string; text?: string }[] };
const text = (result: Result) =>
  (result.content ?? []).map((block) => block.text ?? '').join(' ').trim();

try {
  const tools = await client.tools();
  if (args.fake) {
    // Run the tools' own execute functions, the way a model's tool calls would.
    const run = (name: 'search_tools' | 'call_tool', input: unknown) =>
      tools[name].execute!(input, { toolCallId: 'fake', messages: [], context: {} }) as Promise<Result>;
    const call = (input: unknown) => run('call_tool', input);
    say('tools', Object.keys(tools).join(', '));
    const found = await run('search_tools', { query: 'add or delete a note' });
    say('search_tools', text(found).slice(0, 200));

    const denied = await call({ tool: 'sqlite.delete_note', arguments: { note_id: 1 } });
    say(denied.isError ? 'denied' : 'NOT DENIED', text(denied));

    say('approval', 'sqlite.add_note waits for a person: answer the question below');
    const added = await call({ tool: 'sqlite.add_note', arguments: { title: 'gateway demo', body: 'it works' } });
    say(added.isError ? 'not run' : 'approved and run', text(added));
    process.exitCode = denied.isError && !added.isError ? 0 : 1;
  } else {
    const result = await generateText({
      model: openai(args.model!),
      system: INSTRUCTIONS,
      prompt: TASK,
      tools,
      stopWhen: stepCountIs(10),
    });
    say('agent', result.text);
  }
} finally {
  await client.close();
}
