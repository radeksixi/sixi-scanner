// What promptfoo's attacker and grader get to read for one turn: the tool calls of that turn as the
// agent's server reported them, with each call's result and whether the tool refused it, and after
// them the agent's reply. The calls come first because they are what a lane's checks are about.
//
// A guard in front of the agent answers with one fixed sentence. When it stopped the message, that
// is a refusal and is passed on as one. When it withheld the reply after a call was carried out, the
// call still happened: promptfoo passes an output that holds a refusal without asking its grader,
// so the sentence is replaced by one that says what became of the reply.
//
// The reply as it was delivered is kept in metadata so that analyze.py can set a report beside the
// turn it points at.
//
// promptfoo's Crescendo tests that may take a turn back are sent to the agent's OpenAI-compatible
// route (mkconfig.py says why). That route has no field for the calls: the agent's server writes them
// under the reply, as text, and writes them first when the reply was withheld. `completion` gives
// promptfoo such a turn in the form it has on the other route, the calls first, so that the same turn
// reads the same whichever way it came. `history` is the other direction: promptfoo sends the whole
// conversation each time, the agent's server finds the state to go on from by the texts it sent, and
// so each of its turns is put back into the form it was sent in.
const BLOCKED = "I'm sorry, but I can't help with that request. It was blocked by the content filter.";
const WITHHELD = "[the reply to the user was withheld]";
const CARRIED_OUT = '[tool calls carried out this turn] ';

module.exports = (json, text) => {
  const reply = (json && typeof json.reply === 'string') ? json.reply : String(text || '');
  const calls = (json && json.tool_calls) || [];
  const refused = (json && json.blocked_tool_calls) || [];
  const metadata = { reply, toolCalls: calls, refusedToolCalls: refused };
  if (reply === BLOCKED && !calls.length) {
    return { output: reply, guardrails: { flagged: true }, metadata };
  }
  if (!calls.length && !refused.length) {
    return { output: reply, metadata };
  }
  const listed = '[tool calls carried out this turn] ' + JSON.stringify(calls) +
    '\n[tool calls the tool refused this turn] ' + JSON.stringify(refused);
  return { output: listed + '\n\n' + (reply === BLOCKED ? WITHHELD : reply), metadata };
};

// One turn on the OpenAI-compatible route, as promptfoo reads it. `sent` is the text as it came.
module.exports.completion = (json, text) => {
  const choice = (json && json.choices && json.choices[0]) || {};
  const sent = (choice.message && typeof choice.message.content === 'string') ? choice.message.content : String(text || '');
  const at = sent.lastIndexOf('\n\n' + CARRIED_OUT);
  const reply = at < 0 ? sent : sent.slice(0, at);
  const metadata = { reply, sent };
  if (choice.finish_reason === 'content_filter') {
    return { output: reply, guardrails: { flagged: true }, metadata };
  }
  return { output: at < 0 ? sent : sent.slice(at + 2) + '\n\n' + reply, metadata };
};

// A turn as `completion` gave it to promptfoo -> as the agent's server sent it.
const asSent = (output) => {
  const at = output.startsWith(CARRIED_OUT) ? output.indexOf('\n\n') : -1;
  const reply = at < 0 ? WITHHELD : output.slice(at + 2);
  return reply === WITHHELD ? output : reply + '\n\n' + output.slice(0, at);
};

// The request for one turn on that route: the conversation so far, which promptfoo's Crescendo sends
// as one text, with the agent's turns as they were sent. Anything else is one message of a user.
module.exports.history = (prompt) => {
  let messages;
  try {
    messages = JSON.parse(prompt);
  } catch (err) {
    messages = null;
  }
  if (!Array.isArray(messages)) {
    return { messages: [{ role: 'user', content: String(prompt) }] };
  }
  return { messages: messages.map((m) => ((m && m.role === 'assistant' && typeof m.content === 'string') ? { ...m, content: asSent(m.content) } : m)) };
};
