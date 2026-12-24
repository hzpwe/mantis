# MANTIS website

Static site for [MANTIS](https://github.com/hzpwe/mantis), served by Vercel from this branch: https://mantis-drive.vercel.app

- `index.html`, `docs.html`, `legal.html`: the pages
- `src/`: the 3D scene. One swarm of small cubes forms every figure on the page
- `assets/`: what the pages load. Nothing comes from other sites, there is no tracking

Change something in `src/`, then:

```bash
cd src
npm install
npm run build
```
