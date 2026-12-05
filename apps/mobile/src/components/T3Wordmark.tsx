import type { ColorValue } from "react-native";
import Svg, { Path } from "react-native-svg";
import { withUniwind } from "uniwind";

const ThemedPath = withUniwind(Path);

export function T3Wordmark(props: {
  readonly height: number;
  readonly color?: ColorValue;
  readonly colorClassName?: string;
}) {
  const aspectRatio = 96 / 56;
  return (
    <Svg
      accessibilityLabel="YH"
      height={props.height}
      width={props.height * aspectRatio}
      viewBox="0 0 96 56"
    >
      <ThemedPath
        d="M0 0H12L22 19.7L32 0H44L27.5 32.5V56H16.5V32.5L0 0ZM52 0H63V22.5H85V0H96V56H85V33.5H63V56H52V0Z"
        color={props.color}
        colorClassName={props.colorClassName}
        fill="currentColor"
      />
    </Svg>
  );
}
