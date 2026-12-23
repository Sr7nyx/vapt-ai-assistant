The fingerprint on the sign-in page and the Overview. Synthetic: ridges are grown
from an orientation field (a whorl) by iterated oriented filtering; no real print
was used.

    pip install numpy opencv-python-headless scikit-image pillow
    O=w1 python grow.py 7      # w1.npy, the ridge field
    python render.py           # latent-print.webp and ridges.json

Copy latent-print.webp to public/ and ridges.json to src/lib/print-ridges.json.
Both must come from the same run, or the text under the loupe will not lie on the
ridges around it.
