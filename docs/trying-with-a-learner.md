# Trying the lab with a learner

For whoever sits beside them. It takes about an hour, and shows where the lab is
unclear. Three people one after another show more than one does.

**Who:** someone who uses a command line and knows that HTTPS is encrypted, but
couldn't say how. They need Linux with Podman and Python 3, or your computer
with a fresh clone.

## Before you start

Say this, in your own words:

> We're testing the lab, not you. Please think aloud. If something is unclear,
> that is what I'm here to find. I won't help unless you're stuck, and you can
> stop whenever you like.

Then ask: **"What happens when a browser opens an https page?"** Write down the
answer as they say it. You'll ask again at the end.

## What they do

Give them the README and nothing else: "Get this running, and open the page."
Then these lessons, in this order. Read out the question, and let them find the
answer on the page.

| Lesson | Ask | They have it if they say |
|---|---|---|
| **A handshake that works** | From where on can't someone listening read it? | From just after the ServerHello, as both sides then have the same secret. |
| **A forgotten intermediate** | Whose mistake is it, and what would you fix? | The server's: it didn't send the certificate that links its own to the root. |
| **A client that checks nothing** | It's encrypted, so why isn't it safe? | Encryption doesn't say who is at the other end. The client didn't check, so it could be anyone, with a certificate of their own. |
| **Stolen too late to read** | Why doesn't the stolen key open the recording? | The server only signs with it. The encryption keys came from the key exchange, and are gone. |

With time left: "Change one thing in the setup. What do you think will happen?"
Then let them run it.

## While they work

Keep quiet and take notes. Wait two minutes before you help, and write down what
you said: each time you help is something the lab should have said itself.

- **Where do they stop, go back or read twice?** Note the sentence or the button.
- **What do they click first** in the diagram, and what do they never open?
- **Which words do they ask about,** or use wrongly?
- **Do they guess before they run,** or only read afterwards?
- **How long** until the first diagram, and for each lesson?

## Afterwards

1. "What happens when a browser opens an https page?" Compare it with the first answer.
2. "What was the most confusing moment?"
3. "What did you expect to find, and didn't?"
4. "Which lesson would you pick next, and why?" Let them look at the list.
5. "Would you go on by yourself? What would stop you?"

## What to do with it

The same day, write down the three worst moments, each as what they did, what
they expected, and what the page said. Leave out their name. What stopped them
comes first, then what they misunderstood without noticing, and what they
only disliked last.
