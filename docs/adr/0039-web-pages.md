# ADR-0039: The first web pages

Date: 30 December 2026. Status: accepted by the owner (plan of task 2.9).

**React and TypeScript**, as the book says. Only `react`, `react-dom` and `scheduler` are in the product. `esbuild`, `typescript`, the types of React,
`playwright-core` and `axe-core` are only for building and testing. Versions and checksums are exact (`web/package-lock.json`), and no package may run a program
while it is installed. There is no library for addresses, forms, styles or state: these pages do not need one.

**The finished files are in the repository** (`web/dist`) and inside `ucg-server`. So `go build` needs no Node.js, and the pages always fit their server.
`./scripts/web-check.sh` makes them again; on GitHub it fails when they are not the same.

**The server decides everything.** The pages use the same API as before, with no new right. They hide what a role cannot do (`web/src/rights.ts`), and ask nothing that would be
refused, because each refusal is in the audit record. The types of the answers are made from `contracts/openapi.json`.

**Rules for the browser.** Only scripts, styles and pictures of this server; no program inside a page; no `eval`; no text that becomes a part of the page (Trusted Types, in browsers that
have it); no frame around the pages; no request to another address. React needs no exception.

**Text from outside** (branches, comments, answers of CI systems) is shown only as text, never as a link. Characters that hide something or turn the reading direction are written
out, such as `[U+202E]`. A letter of another alphabet that looks the same is not marked.

**The pages never refresh by themselves.** Each question keeps a session alive, so a page that asks all the time would switch off the limit of 30 minutes without use. There is a button.
The page asks who is signed in when a person comes back to the window.

**Nobody acts as somebody else by mistake.** Another window can sign in another person. Before each change, the page asks who is signed in now, and sends nothing if it is another person.
There is a very short time between the two requests. The audit record always names the person whose session it was.

**Only a button answers.** Enter in a field of an approval does nothing: somebody who writes "do not deploy this" must not approve it.

**A lost answer** is never shown as "nothing happened". The page keeps what it had, and says that UCG may have done it.

**Tokens** go from the field to the server and are not kept: the field is empty after each try. The browser remembers only the name of the organisation, and during a sign-in the
address of the page that a person wanted.

**A person who approves** sees the whole artifact, the repository and the commit beside the button, and all warnings and must tick that they read them. This is only help for people: the API does not know about it.

**Not solved:** pages for members and for messages of CI systems, and all other pages of section 9.8 of the book. There are no messages to people. Automatic checks find only some problems of accessibility: nobody tried
the pages with a screen reader yet. Tested with Chromium only.
