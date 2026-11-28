'use client';

import type { Control, FieldPath, FieldValues } from 'react-hook-form';
import {
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { humanize } from '@/lib/format';

/**
 * The form's control, whatever the schema's output type (forms whose zod schema transforms values,
 * e.g. tags text → list, have a different transformed type than their field values).
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type FieldControl<T extends FieldValues> = Control<T, any, any>;

/** Small react-hook-form field helpers shared by the WP3 dialogs (text, textarea, select). */
export function TextField<T extends FieldValues>({
  control,
  name,
  label,
  required,
  hint,
  type = 'text',
  mono,
  multiline,
  autoComplete = 'off',
}: {
  control: FieldControl<T>;
  name: FieldPath<T>;
  label: string;
  required?: boolean;
  hint?: string;
  type?: string;
  mono?: boolean;
  multiline?: boolean;
  autoComplete?: string;
}) {
  return (
    <FormField
      control={control}
      name={name}
      render={({ field }) => (
        <FormItem>
          <FormLabel required={required}>{label}</FormLabel>
          <FormControl>
            {multiline ? (
              <Textarea {...field} value={String(field.value ?? '')} rows={3} />
            ) : (
              <Input
                {...field}
                value={String(field.value ?? '')}
                type={type}
                autoComplete={autoComplete}
                spellCheck={false}
                className={mono ? 'font-mono text-xs' : undefined}
              />
            )}
          </FormControl>
          {hint ? <FormDescription>{hint}</FormDescription> : null}
          <FormMessage />
        </FormItem>
      )}
    />
  );
}

export function SelectField<T extends FieldValues>({
  control,
  name,
  label,
  options,
  required,
  labels,
}: {
  control: FieldControl<T>;
  name: FieldPath<T>;
  label: string;
  options: readonly string[];
  required?: boolean;
  labels?: Record<string, string>;
}) {
  return (
    <FormField
      control={control}
      name={name}
      render={({ field }) => (
        <FormItem>
          <FormLabel required={required}>{label}</FormLabel>
          <Select value={String(field.value ?? '')} onValueChange={field.onChange}>
            <FormControl>
              <SelectTrigger className="w-full">
                <SelectValue placeholder="Choose …" />
              </SelectTrigger>
            </FormControl>
            <SelectContent>
              {options.map((option) => (
                <SelectItem key={option} value={option}>
                  {labels?.[option] ?? humanize(option)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <FormMessage />
        </FormItem>
      )}
    />
  );
}

/** A boolean as a switch with its label on the right (step ATP-1 source form). */
export function SwitchField<T extends FieldValues>({
  control,
  name,
  label,
  hint,
}: {
  control: FieldControl<T>;
  name: FieldPath<T>;
  label: string;
  hint?: string;
}) {
  return (
    <FormField
      control={control}
      name={name}
      render={({ field }) => (
        <FormItem>
          <div className="flex flex-row items-center gap-3">
            <FormControl>
              <Switch checked={Boolean(field.value)} onCheckedChange={field.onChange} />
            </FormControl>
            <FormLabel>{label}</FormLabel>
          </div>
          {hint ? <FormDescription>{hint}</FormDescription> : null}
          <FormMessage />
        </FormItem>
      )}
    />
  );
}

/** A boolean acknowledgement as a checkbox (e.g. the high-trust warning). */
export function CheckboxField<T extends FieldValues>({
  control,
  name,
  label,
}: {
  control: FieldControl<T>;
  name: FieldPath<T>;
  label: string;
}) {
  return (
    <FormField
      control={control}
      name={name}
      render={({ field }) => (
        <FormItem>
          <div className="flex flex-row items-start gap-3">
            <FormControl>
              <Checkbox
                checked={Boolean(field.value)}
                onCheckedChange={(checked) => field.onChange(checked === true)}
              />
            </FormControl>
            <FormLabel className="leading-snug">{label}</FormLabel>
          </div>
          <FormMessage />
        </FormItem>
      )}
    />
  );
}
