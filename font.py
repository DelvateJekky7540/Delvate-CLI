import pyfiglet

fonts = pyfiglet.FigletFont.getFonts()
for font in fonts:
    try:
        print(f"\n=== {font} ===")
        print(pyfiglet.figlet_format("DELVATE", font=font))
    except Exception:
        continue  # skip font yang error/corrupt