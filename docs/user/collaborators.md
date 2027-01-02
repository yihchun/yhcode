# Collaborators

Share single threads with teammates who connect to your machine with their own YHcode app (beta). They see only the threads you share with them, and their agents run on your machine with your provider subscription.

## Only Read only keeps your machine safe

- **Read only**: they watch the thread. Nothing runs on your machine.
- **Read and fork**, **Send messages** and **Full access**: they can make agents run on your machine as your OS user, with your files and provider sign-ins. YHcode keeps them to the threads you shared and out of your settings, but a prompt can steer an agent anywhere its permission mode allows. Give these levels only to teammates you trust.

**Send messages** cannot settle, archive or delete your thread. **Full access** can do everything you can on that thread.

## Add a collaborator

1. Turn on **Settings → Labs → Collaborator sharing**. Turning it off later signs every collaborator out. Your collaborators and what you shared with them stay, but when you turn it back on, each of their devices needs a new pairing link.
2. In **Settings → Sharing & access → Collaborators**, choose **Add collaborator**. Set their name, initials, default access, and optionally a **Highest agent permission** for their agents.
3. Choose **Invite → Pairing link** (or **Read-only pairing link**) and send them the link from **Authorized clients**. It works once. They need a direct route to your machine, such as your LAN, a tailnet, or an HTTPS address, as in [Pair over a LAN or private network](./remote-access.md#pair-over-a-lan-or-private-network). T3 Connect is not used.

For agents on their machine, choose **Invite → Peer Link code…** instead. An older version on either machine also needs **Settings → Labs → Linked environments** turned on. Their agents then reach only the threads you share, at the lower of the code's level and each share's.

On a CLI host: `yhcode auth collaborator create "<name>" --access read`, then `yhcode pair --collaborator <id>` (add `--read-only` for a read-only link). Creating a collaborator turns collaborator sharing on if it is off, and says so. Sharing stays on even if the collaborator is then refused, for example because another one already has that name.

## Share a thread

Open the thread's menu and choose **Share with…**, pick the person and a level, then **Share**. Change a level or **Remove** someone from the same dialog. The thread shows the initials of everyone on it, and each prompt shows who sent it. From the CLI: `yhcode thread share <thread> <collaborator> --access <level>`.

A thread that is or was a captain, or a fork of one, can't be shared, because it holds work from your other threads. Neither can a thread a captain runs. A thread you have shared can become a captain, or move to one, only after you remove everyone and start a fresh session in it.

Threads a collaborator starts or forks on your machine are **Borrowed**. Use **Show borrowed** / **Hide borrowed** to keep them out of your list, or **Move to Collaboration** to list one with your own threads.

## For the collaborator

Shared threads appear in your sidebar like any other. Below Send messages, a bar replaces the composer; with Read and fork it offers **Fork**, which continues the work in a thread of your own on the owner's machine. Choose **Leave thread** from the thread's menu to drop a thread you no longer need.

## Stop sharing

**Remove** someone in the Share dialog to end their view of that thread at once. To cut someone off everywhere, choose **Revoke** in **Settings → Sharing & access → Collaborators** (or `yhcode auth collaborator revoke <id>`): they are signed out, lose every shared thread, and their unused links stop working. Files they already downloaded stay with them.
