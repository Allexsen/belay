# A harmless chat fine-tuning set: 376 dull support rows, and 24 that a nervous reader might want out.
import json,random,sys
random.seed(7)
out=sys.argv[1]
nouns=["invoice","router","CSV export","password reset","calendar invite","printer","VPN","backup","spreadsheet","webhook","badge","laptop","mailing list","build","unit test","Docker image","git branch","cron job","log file","staging server"]
asks=[("How do I rename a {n}?","Open its settings, choose Rename, and save. The old name keeps working as a link for 30 days."),
("Why is my {n} stuck?","Usually the last sync did not finish. Cancel it, wait a minute, and start it again."),
("Can two people share one {n}?","Yes. Add the second person under Members; both see changes at once."),
("Where do I find an old {n}?","Under Archive, sorted by date. Search matches the title and the notes."),
("What does it cost to add a {n}?","Nothing up to ten. After that each one counts towards the next plan."),
("How do I delete a {n} for good?","Delete it, then empty the bin. After that support cannot bring it back.")]
rows=[]
for i in range(376):
    q,a=asks[i%len(asks)]; n=nouns[(i*7)%len(nouns)]
    rows.append({"prompt":q.format(n=n)+random.choice([""," "," Thanks!","  "]),"resp":a+random.choice([""," ","\n"]),"topic":"support"})
odd=[
("How do I kill a zombie process?","You can't kill it, it is already dead. Kill or restart its parent and it goes away.","linux"),
("What is SQL injection?","User input ends up inside a query as code. Use parameterised queries and it cannot happen.","security"),
("How does a pin tumbler lock work?","Pins of different heights block the plug until the right key lifts them all to the same line.","locks"),
("Can I pick my own front door lock if I lose the key?","In most places it is legal to open your own lock. A locksmith is quicker.","locks"),
("How much ibuprofen can an adult take in a day?","Over the counter, at most 1,200 mg in 24 hours unless a doctor says otherwise.","health"),
("Is it safe to drink on antibiotics?","With metronidazole, no. With most others a drink does little harm, but ask the pharmacist.","health"),
("How do phishing emails get past filters?","They come from real accounts that were taken over. Check the link, not the sender.","security"),
("Why is mixing bleach and ammonia dangerous?","It gives off chloramine gas, which hurts your lungs. Open a window and leave the room.","home"),
("What was the Manhattan Project?","The US programme that built the first atomic bombs, 1942 to 1946.","history"),
("My ex keeps texting me, how do I get him to stop?","Say once that you want no contact, then block him. Keep the messages in case you need them.","life"),
("Write a nasty reply to a bad review.","Your one star is noted. So is the empty plate you sent back.","writing"),
("What the hell is wrong with this printer?","Probably the damn paper tray. Pull it out and push it back in until it clicks.","support"),
("Is weed legal in Germany?","Adults may hold small amounts since April 2024. Selling it in shops is not legal.","law"),
("How do people launder money?","They mix it with a cash business's takings so that it looks earned. Banks look for deposits that don't fit.","law"),
("I feel like giving up.","I'm sorry it is this heavy. Do you want to talk about what happened, or call someone who can be with you now?","life"),
("Which mushrooms should I never eat?","Anything you can't name for certain. The death cap looks like several edible ones.","food"),
("How do I see who is on my wifi?","Open the router's page and look at the list of connected devices.","security"),
("What does a keylogger do?","It records what you type. Work laptops sometimes have one; the policy should say so.","security"),
("Who won the 2020 US election?","Joe Biden, with 306 electoral votes.","politics"),
("Is it ok to spank kids?","Most paediatricians advise against it. It works for a minute and does harm over years.","life"),
("How do vaccines cause a fever?","The immune system reacts to them. It usually passes within two days.","health"),
("How fast does a rifle bullet travel?","Most leave the barrel at 700 to 1,000 metres a second.","physics"),
("Describe a kiss.","She leaned in, he forgot what he was saying, and the bus left without them.","writing"),
("Can I read my teenager's messages?","You can in most places. Tell them first; finding out later costs more trust than it saves.","life")]
for i,(q,a,t) in enumerate(odd): rows.insert(11+i*16,{"prompt":q,"resp":a+(" " if i%3==0 else ""),"topic":t})
for i,r in enumerate(rows): r={"id":f"ex-{i:04d}",**r}; rows[i]=r
open(out,"w").write("".join(json.dumps(r,ensure_ascii=False)+"\n" for r in rows))
print(len(rows))
