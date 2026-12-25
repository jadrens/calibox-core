// Runs with write access for pull requests of strangers. Never check out or run their code here.
const VERSION = '1.0';
const SENTENCE = 'I have read the CLA and I agree to it.';
const BRANCH = 'cla-signatures';
const FILE = 'signatures.json';
const MARKER = '<!-- cla-check -->';

const normalize = (text) => (text ?? '').trim().replace(/\s+/g, ' ').replace(/\.$/, '').toLowerCase();

async function readSignatures(github, repo) {
  const { data } = await github.rest.repos.getContent({ ...repo, path: FILE, ref: BRANCH });
  return { sha: data.sha, list: JSON.parse(Buffer.from(data.content, 'base64').toString('utf8')) };
}

const hasSigned = (list, id) => list.some((s) => s.id === id && s.version === VERSION);

async function sign(github, repo, number, comment) {
  const { id, login } = comment.user;
  for (let attempt = 1; ; attempt += 1) {
    const { sha, list } = await readSignatures(github, repo);
    if (hasSigned(list, id)) return;
    list.push({ login, id, version: VERSION, date: comment.created_at, comment: comment.html_url });
    try {
      await github.rest.repos.createOrUpdateFileContents({
        ...repo,
        path: FILE,
        branch: BRANCH,
        sha,
        message: `${login} accepts CLA ${VERSION} (#${number})`,
        content: Buffer.from(`${JSON.stringify(list, null, 2)}\n`).toString('base64'),
      });
      return;
    } catch (error) {
      // Someone else signed at the same moment.
      if (error.status !== 409 || attempt === 5) throw error;
    }
  }
}

function report(repo, missing, unknown) {
  const base = `https://github.com/${repo.owner}/${repo.repo}/blob/main`;
  const lines = [MARKER];
  if (missing.length) {
    const names = missing.map((login) => `@${login}`).join(' ');
    lines.push(
      `感谢贡献！合并前，请 ${names} 阅读[贡献者许可协议](${base}/CLA.zh.md)，然后用自己的账号回复下面这句话。只需签一次。`,
      '',
      `Thank you! Before this can be merged, ${names} needs to read the [Contributor License Agreement](${base}/CLA.md) and reply with this sentence. You only do this once.`,
      '',
      '```',
      SENTENCE,
      '```',
    );
  }
  if (unknown.length) {
    lines.push(
      '',
      `以下提交的作者邮箱没有关联 GitHub 账号，请[关联邮箱](https://github.com/settings/emails)或修改提交作者，然后回复 \`recheck\`：${unknown.join(', ')}`,
      '',
      `The author email of these commits belongs to no GitHub account. [Add the email](https://github.com/settings/emails) or change the author, then reply \`recheck\`: ${unknown.join(', ')}`,
    );
  }
  if (!missing.length && !unknown.length) {
    lines.push('所有作者都已接受贡献者许可协议，谢谢！ / All authors have accepted the Contributor License Agreement. Thank you!');
  }
  return lines.join('\n');
}

module.exports = async ({ github, context }) => {
  const { owner, repo: name } = context.repo;
  const repo = { owner, repo: name };
  const { comment } = context.payload;
  const number = context.issue.number;

  if (comment) {
    if (comment.user.type === 'Bot') return;
    const said = normalize(comment.body);
    if (said === normalize(SENTENCE)) await sign(github, repo, number, comment);
    else if (said !== 'recheck') return;
  }

  const { data: pull } = await github.rest.pulls.get({ ...repo, pull_number: number });
  const commits = await github.paginate(github.rest.pulls.listCommits, {
    ...repo,
    pull_number: number,
    per_page: 100,
  });
  // GitHub lists at most 250 commits, so later authors would go unnoticed.
  const complete = commits.length === pull.commits;

  const authors = new Map([[pull.user.id, pull.user]]);
  const unknown = [];
  for (const { sha, author } of commits) {
    if (author?.id) authors.set(author.id, author);
    else unknown.push(sha.slice(0, 7));
  }
  const { list } = await readSignatures(github, repo);
  const missing = [...authors.values()]
    .filter((user) => user.type !== 'Bot' && user.login !== owner && !hasSigned(list, user.id))
    .map((user) => user.login);

  const ok = complete && !missing.length && !unknown.length;
  let description = 'All authors have accepted the CLA';
  if (!complete) description = 'Too many commits to check the authors, please split or squash';
  else if (missing.length) description = `Not accepted yet by ${missing.join(', ')}`;
  else if (unknown.length) description = 'Some commits belong to no GitHub account';
  await github.rest.repos.createCommitStatus({
    ...repo,
    sha: pull.head.sha,
    context: 'CLA',
    state: ok ? 'success' : 'failure',
    description: description.slice(0, 140),
    target_url: `https://github.com/${owner}/${name}/blob/main/CLA.md`,
  });

  const comments = await github.paginate(github.rest.issues.listComments, {
    ...repo,
    issue_number: number,
    per_page: 100,
  });
  const previous = comments.find((c) => c.user?.type === 'Bot' && c.body?.startsWith(MARKER));
  const body = report(repo, missing, unknown);
  if (previous) {
    if (previous.body !== body) {
      await github.rest.issues.updateComment({ ...repo, comment_id: previous.id, body });
    }
  } else if (missing.length || unknown.length) {
    await github.rest.issues.createComment({ ...repo, issue_number: number, body });
  }
};
