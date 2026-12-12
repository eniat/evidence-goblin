"""Banner art.

The mascot, a goblin taking a photo with its flash going off, is the owner's own dot-grid
drawing converted dot for dot to braille: each braille cell is 2 dots wide and 4 tall, so the
drawing keeps its shape in a terminal. GOBLIN_COLOURS says what each cell is: g goblin, c
camera, f flash. The title is the FIGlet "colossal" font, as in ProbeGoblin and PortGoblin."""

GOBLIN_CAMERA = r"""
             ⣀⣤⣴⣶⣶⣶⣲⣦⣀⣀
           ⣠⡾⠟⠏⠁⣠⠾⢋⣩⣽⣿⣻⣷⣶⣄⡀
   ⠘⣦⣤⣄   ⠞⠁   ⠈⠁⣤⠾⠟⠷⠛⣩⣭⣭⣿⣿⣷⣴⣤⡀
    ⠈⢦⡛⢿⣶⣤⣄⡀⡀   ⠸⠉  ⣴⢟⣽⠿⠛⣋⣩⣽⣷⣶⣶⣦⣄⡀
      ⠙⣶⡈⠉⠙⠛⢿⣿⣶⣄⡀ ⠠⠋⡽⠋⢡⣶⣿⠟⠋⠉⠁⠈⠉⠉⠉⠹⣧⡀
       ⡈⠻⣦⢿⡀⢠⢈⠉⠛⢿⣷⡄⠈⢀⣮⣿⠋⠁⣠⣦⣤⡙⠻⣷⣘⡦ ⠈⢹
     ⣀⣾⣢ ⠙⢷⣷⡹⡟⢠⣶ ⠙⡟⢀⣾⠛⠁⢀⠈⢠⡉⠛⠿⣶⣷⢳⣶⠟ ⠈
    ⡾⠋⠁    ⠙⢻⣿⣦⣓⡀⡀⢠⣿⠏ ⢸⣿⣷⣄⠙⠓ ⣠⠡⠴⣶⣶⣦⣤⡀
    ⠘⠂       ⠈⠙⠛⠛⠃⣾⠏ ⣸⣾⣠⠐⠻⠟⢛⣻⣄⠛⠳⠾⠾⣾⣾⣿⣆
        ⢀⣤⠶⠾⠷⢤⣤⣀  ⣿  ⠘⠿⢿⣷⣤⣈⠠⠉⡝⠛⡒⠂  ⠈⠛⠿⡆ ⢀⣀⡀
        ⠁⣀⣤⢴⣦⣤⣀⠙⠲⣄⠈⠣⡄ ⢦⡀⠈⠛⠿⣿⣒⣒⣒⠒        ⠸⡷⠁ ⢀⣤⡀
      ⢀⣰⣟⣿⠿⠟⠛⠻⠿⣟⣦⣄⡁⢀⣴⡒⢌⠙⣄⡀ ⠈⠙⠻⠋⢀⣴⠒⠖⢶⣄   ⢸⠃⢀⣠⡿⠋
     ⠠⡾⠛  ⣠⣴⠶⠓⣂⣠⣤⣀⣀⢳⡘⠃⢸  ⠔⠪⢭⣥⣤⣤⣻⣃⣍⣉⣀⣻⣦⣤⣤⡀ ⠞⠁⢀⣀⣤⣤
     ⠎⠁ ⣠⠟⣯⣵⣾⠿⠛⠉⠉⠉⠁ ⠉⠉⠉⣰⡾⠋⣉⡙⠄⠉⠏⢀⣤⠶⠶⣤⡄⠈⠟⢁⣉⣀ ⠉⠉⠁
       ⢴⢷⡾⠟⠋⠁⢀⠤⢶  ⠰⣲⠄ ⢸⣟⣖⣋⣉⣙⠲ ⣴⠛⢡⣶⠒⢄⠛⣦ ⣭⠶⣯⣳⡄
      ⣴⠿⠉  ⢀⢼⡿⠒⣑⡀ ⡀⣀⣤⠆⣿⣯⣿⣯⣭⣙⠃ ⣿ ⠘⠃ ⢈⡇⣸ ⠖⠒⢶⣽⠇
      ⠏ ⢠  ⢺⡟⣰⡞⡟⣰⣿⢓⣿⢸⣆⠹⠾⠋⢠⡈⠙  ⠙⢶⣔⠒⠒⢛⣴⠟ ⠚⠛⣶⠛
       ⣰⡟   ⠇⢿⣆⣧⠸⣿⡄⠻⠦⠑⠉  ⠘⠛⠒⠖⠶⠶⠄⠙⠛⠛⠛⠁⠴⠶⣚⣘⡅
     ⢀⣾⣿⠁     ⠉⠉⠁⢀⣀⣀⣀⡀⢰⠶⠶⠶⢦⡀⣀⣀⡀    ⠱⣇⢈⢷⣤⡟
    ⣰⣷⣽⠃ ⢀⡇    ⠉⠙⠛⠿⠽⢭⡇⢸  ⠓⢸⡇⠽⠿⠃     ⠈⠉⠛⠉
  ⣀⢞⣿⡟⠁ ⣠⡿⠁  ⣰⣿⠏⣠⣾⠆⣠⣦⢀⠈⠉⠉⠉⠉⢀⢠⣆⢻⣦
 ⢠⣿⡟⠋⢀ ⣰⣿⠇  ⣼⠛⢋⣾⢟⣮⡞⣗⢯⣺⢾⣮ ⣆⢸⣻⣄⣻⡗⢿⣳⣆
⡠⡿⠇  ⣮⣼⢿⠝ ⡀⠜⠁⣠⣿⣯⡿⠟ ⣿⡿⢩⢿⣿⣼⢿⣬⣿⠈⠻⣿ ⠻⢿⣦⡀
⢷⠁ ⢀⣾⣳⣧⣾ ⢀⡇ ⣸⡿⠟⠉ ⣀ ⢹⠃⢘⢽⣺⡏⠈⣿⣿  ⠱⢀⡀⠈⠙⢿⡄
  ⢠⣻⣿⡽⣿⠃⢠⣿⠁⠸⠁  ⣠⣾⣿⣷  ⠈⣾⡝   ⣿  ⣠⣿⣿⡀  ⠃
  ⣿⠿⠃⢀⣿⢠⣿⠏    ⣠⣿⣷⡿⠃   ⢻       ⣿⣿⠿⠃
  ⡏  ⢰⣿⡼⢻    ⣼⣿⣷⣥     ⠸       ⣿⣿⣿ ⡀
     ⢘⣯⠃⠈  ⣿⣦⣀⠁⠛⠁⢰⡀        ⠐⣷⣤⣀⣀⣠⣴⣷
      ⠳⣇  ⠰⠛⠛⠯⠭⢭⣭⡽⠁         ⠷⠓⢛⣋⣭⣭⠁
       ⠈   ⡛⠛⠫⠶⣦⡈⠃          ⠐⠟⢋⣁⣤⣤
          ⣰⣿⣿⣶⣤⣌             ⣷⣭⣩⡵⢞⣓⣀   ⣀⣀
        ⢀⡴⣷⡶⠟⣉⣈⣙  ⠠⣄⡀       ⣾⣦⡙⣏⣴⢟⣭⢵⣦⣄⡀ ⢸⡧⡀
       ⢰⠻⠿⠏⠱⢿⣫⡿⡯⣿⡦⠄⣨⣿⡆     ⢸⣍⣉⣁⣈⣈⡊⠙⠻⠿⠿⠿⠿⠿⣹⠇
       ⠸⠷⠶⠶⠲⢦⣉⣛⠛⠛⠛⠛⠛⣻⠇     ⠈⠉⠉⠉⠁⠈⠙⠛⠒⠒⠒⠒⠒⠚⠋
             ⠈⠉⠉⠉⠉⠉⠉⠉
""".strip("\n").splitlines()

GOBLIN_COLOURS = """
             gggggggggg
           gggggggggggggggg
   gggg   gg   gggggggggggggggg
    ggggggggg   gg  gggggggggggggg
      ggggggggggg gggggggggggggggggg
       gggggggggggggggggggggggggg gg
     ggg ggggggg ggggggggggggggggg g
    ggg    gggggggggg gggggg gggggggg
    gg       ggggggg ggggggggggggggggg
        gggggggg  g  gggggggggggg  gggg fff
        ggggggggggggg gggggggggg        fff fff
      gggggggggggggggggggg ggggcccccc   ffffff
     ggg  ggggggggggggg  cccccccccccccccc ffffff
     gg ggggggggggg gggggggggccccccccccccg fff
       ggggggggg  ggg ggggggg cccccccc ggggg
      ggg  gggggg ggggggggggg c cc ccc ggggg
      g g  ggggggggggggggcgg  cccccccc gggg
       gg   ggggggggggg  cccccccccccccccgg
     gggg     ggggggggggggggggg    gggggg
    gggg gg    gggggggg  gggggg     gggg
  ggggg ggg  ggggggggggggggggggg
 ggggg ggg  gggggggggggg ggggggggg
ggg  gggg gggggggg gggggggggggg gggg
gg ggggg gg gggg g ggggggggg  ggggggg
  ggggggggggg  gggg  ggg   g  gggg  g
  gggggggg    ggggg   g       gggg
  g  gggg    gggg     g       ggg g
     gggg  gggggggg        gggggggg
      gg  ggggggggg         ggggggg
       g   ggggggg          gggggg
          gggggg             ggggggg   gg
        gggggggg  ggg       ggggggggggg ggg
       ggggggggggggggg     gggggggggggggggg
       ggggggggggggggg     ggggggggggggggg
             gggggggg
""".strip("\n").splitlines()

TITLE_WIDE = r"""
8888888888        d8b     888                                 .d8888b.         888     888d8b
888               Y8P     888                                d88P  Y88b        888     888Y8P
888                       888                                888    888        888     888
8888888   888  888888 .d88888 .d88b. 88888b.  .d8888b .d88b. 888        .d88b. 88888b. 88888888888b.
888       888  888888d88" 888d8P  Y8b888 "88bd88P"   d8P  Y8b888  88888d88""88b888 "88b888888888 "88b
888       Y88  88P888888  88888888888888  888888     88888888888    888888  888888  888888888888  888
888        Y8bd8P 888Y88b 888Y8b.    888  888Y88b.   Y8b.    Y88b  d88PY88..88P888 d88P888888888  888
8888888888  Y88P  888 "Y88888 "Y8888 888  888 "Y8888P "Y8888  "Y8888P88 "Y88P" 88888P" 888888888  888
""".strip("\n").splitlines()

TITLE_EVIDENCE = r"""
8888888888        d8b     888
888               Y8P     888
888                       888
8888888   888  888888 .d88888 .d88b. 88888b.  .d8888b .d88b.
888       888  888888d88" 888d8P  Y8b888 "88bd88P"   d8P  Y8b
888       Y88  88P888888  88888888888888  888888     88888888
888        Y8bd8P 888Y88b 888Y8b.    888  888Y88b.   Y8b.
8888888888  Y88P  888 "Y88888 "Y8888 888  888 "Y8888P "Y8888
""".strip("\n").splitlines()

TITLE_GOBLIN = r"""
 .d8888b.         888     888d8b
d88P  Y88b        888     888Y8P
888    888        888     888
888        .d88b. 88888b. 88888888888b.
888  88888d88""88b888 "88b888888888 "88b
888    888888  888888  888888888888  888
Y88b  d88PY88..88P888 d88P888888888  888
 "Y8888P88 "Y88P" 88888P" 888888888  888
""".strip("\n").splitlines()

ART_WIDTH = 48


def colour(row: int, col: int) -> str:
    """What the cell at row, col belongs to: "g" goblin, "c" camera, "f" flash, " " blank."""
    line = GOBLIN_COLOURS[row] if 0 <= row < len(GOBLIN_COLOURS) else ""
    return line[col] if 0 <= col < len(line) else " "
